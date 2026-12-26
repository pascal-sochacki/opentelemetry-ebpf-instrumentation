// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package xdp

import (
	"encoding/binary"
	"math"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	typeA     = 1
	typeCNAME = 5
	typeAAAA  = 28
)

const maxHostileCountAllocation = 32 * 1024

func compressedResponse(questionType, recordType uint16, recordData []byte) []byte {
	message := []byte{
		0x12, 0x34, 0x81, 0x80,
		0, 1, 0, 1, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm', 0,
	}
	message = binary.BigEndian.AppendUint16(message, questionType)
	message = binary.BigEndian.AppendUint16(message, 1)
	return append(message, compressedRecord(12, recordType, recordData)...)
}

func compressedRecord(offset, recordType uint16, recordData []byte) []byte {
	record := []byte{0xc0 | byte(offset>>8), byte(offset)}
	record = binary.BigEndian.AppendUint16(record, recordType)
	record = binary.BigEndian.AppendUint16(record, 1)
	record = binary.BigEndian.AppendUint32(record, 60)
	record = binary.BigEndian.AppendUint16(record, uint16(len(recordData)))
	return append(record, recordData...)
}

func validResponses() map[string][]byte {
	aData := []byte{192, 0, 2, 1}
	aaaaData := []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	cnameData := []byte{3, 'w', 'w', 'w', 0xc0, 0x0c}
	withSecondAnswer := func(typ uint16, data []byte) []byte {
		message := compressedResponse(typeA, typeA, aData)
		message[7] = 2
		return append(message, compressedRecord(12, typ, data)...)
	}
	return map[string][]byte{
		"A":            compressedResponse(typeA, typeA, aData),
		"A then AAAA":  withSecondAnswer(typeAAAA, aaaaData),
		"A then CNAME": withSecondAnswer(typeCNAME, cnameData),
	}
}

func TestParseDNSMessageCompressedResponses(t *testing.T) {
	for name, response := range validResponses() {
		t.Run(name, func(t *testing.T) {
			got := parseDNSMessage(response)
			require.NotNil(t, got)
			require.Equal(t, "example.com", got.HostName)
			require.Equal(t, []string{"192.0.2.1"}, got.IPs)
		})
	}
	require.Nil(t, parseDNSMessage(compressedResponse(typeAAAA, typeAAAA, make([]byte, 16))))
	require.Nil(t, parseDNSMessage(compressedResponse(typeA, typeCNAME, []byte{0xc0, 0x0c})))
}

func TestParseDNSMessageNestedCNAMECompression(t *testing.T) {
	for name, compress := range map[string]bool{"uncompressed": false, "compressed": true} {
		t.Run(name, func(t *testing.T) {
			alias := dnsmessage.MustNewName("example.com.")
			target := dnsmessage.MustNewName("www.example.com.")
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})

			if compress {
				b.EnableCompression()
			}

			require.NoError(t, b.StartQuestions())
			require.NoError(t, b.Question(dnsmessage.Question{Name: alias, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}))
			require.NoError(t, b.StartAnswers())
			header := dnsmessage.ResourceHeader{Name: alias, Class: dnsmessage.ClassINET, TTL: 60}
			require.NoError(t, b.CNAMEResource(header, dnsmessage.CNAMEResource{CNAME: target}))
			header.Name = target
			require.NoError(t, b.AResource(header, dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}))
			message, err := b.Finish()
			require.NoError(t, err)

			got := parseDNSMessage(message)
			require.NotNil(t, got)
			require.Equal(t, "example.com", got.HostName)
			require.Equal(t, []string{"192.0.2.1"}, got.IPs)
		})
	}
}

func TestParseDNSMessageRejectsEveryTruncation(t *testing.T) {
	for name, response := range validResponses() {
		t.Run(name, func(t *testing.T) {
			for length := range len(response) {
				if got := parseDNSMessage(response[:length]); got != nil {
					t.Fatalf("parseDNSMessage(%d-byte prefix) = %#v, want nil", length, got)
				}
			}
		})
	}
}

func allocatedBytesPerOperation(operation func()) uint64 {
	const operations = 32

	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	for range operations {
		operation()
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	runtime.KeepAlive(operation)
	return (after.TotalAlloc - before.TotalAlloc) / operations
}

func TestHostileSectionCountsHaveBoundedAllocation(t *testing.T) {
	for name, offset := range map[string]int{"questions": 4, "answers": 6} {
		t.Run(name, func(t *testing.T) {
			message := compressedResponse(typeA, typeA, []byte{192, 0, 2, 1})
			binary.BigEndian.PutUint16(message[offset:], math.MaxUint16)
			require.Nil(t, parseDNSMessage(message))
			allocated := allocatedBytesPerOperation(func() {
				parseDNSMessage(message)
			})
			require.Less(t, allocated, uint64(maxHostileCountAllocation))
		})
	}
}

func TestParseDNSMessageMultipleQuestionsAndAnswers(t *testing.T) {
	message := []byte{
		0, 1, 0x81, 0x80, 0, 2, 0, 2, 0, 1, 0, 1,
		1, 'a', 0, 0, typeA, 0, 1,
		1, 'b', 0, 0, typeA, 0, 1,
	}
	message = append(message, compressedRecord(12, typeA, []byte{192, 0, 2, 1})...)
	message = append(message, compressedRecord(19, typeA, []byte{192, 0, 2, 2})...)
	// Authority and additional sections are outside the captured data.
	got := parseDNSMessage(message)
	require.NotNil(t, got)
	require.Equal(t, "a", got.HostName)
	require.Equal(t, []string{"192.0.2.1", "192.0.2.2"}, got.IPs)

	message[19], message[20] = 0xff, 0xff
	require.Nil(t, parseDNSMessage(message))
}

func TestParseDNSMessageRejectsPartialResults(t *testing.T) {
	message := compressedResponse(typeA, typeA, []byte{192, 0, 2, 1})
	message[7] = 2
	require.Nil(t, parseDNSMessage(message))
	for _, length := range []int{0, 3, 5, 16} {
		record := compressedRecord(12, typeA, make([]byte, length))
		require.Nil(t, parseDNSMessage(append(message, record...)))
	}
}

func TestParseRecordCompressionPointerBoundaries(t *testing.T) {
	message := compressedResponse(typeA, typeA, []byte{192, 0, 2, 1})
	message[7] = 2
	start := uint16(len(message))
	message = append(message, compressedRecord(12, typeA, []byte{192, 0, 2, 0})...)
	end := uint16(len(message))
	for _, offset := range []uint16{start, end - 2, end, end + 1, (1 << 14) - 1} {
		binary.BigEndian.PutUint16(message[start:], 0xc000|offset)
		require.Nil(t, parseDNSMessage(message), "pointer offset %d", offset)
	}
	binary.BigEndian.PutUint16(message[start:], 0xc000|(end-1))
	require.NotNil(t, parseDNSMessage(message))
}

func TestParseDNSMessageRejectsInvalidQuestionNames(t *testing.T) {
	noQuestions := []byte{0, 1, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0}
	noQuestions = append(noQuestions, compressedRecord(0, typeA, []byte{192, 0, 2, 1})...)
	require.Nil(t, parseDNSMessage(noQuestions))

	var overlong []byte
	for _, length := range []int{63, 63, 63, 62} {
		overlong = append(overlong, byte(length))
		overlong = append(overlong, make([]byte, length)...)
	}
	for _, label := range [][]byte{nil, append([]byte{64}, make([]byte, 64)...), overlong} {
		message := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
		message = append(message, label...)
		message = append(message, 0, 0, typeA, 0, 1)
		message = append(message, compressedRecord(12, typeA, []byte{192, 0, 2, 1})...)
		require.Nil(t, parseDNSMessage(message))
	}
}

func FuzzParseDNSMessage(f *testing.F) {
	for _, response := range validResponses() {
		f.Add(response)
		f.Add(response[:len(response)-1])
	}
	f.Add([]byte{0, 1, 0x81, 0x80, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0})
	f.Add([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 63, 'a'})

	f.Fuzz(func(t *testing.T, data []byte) {
		entry := parseDNSMessage(data)
		if entry != nil && (entry.HostName == "" || len(entry.IPs) == 0) {
			t.Fatalf("parsed entry has empty required field: %#v", entry)
		}
	})
}
