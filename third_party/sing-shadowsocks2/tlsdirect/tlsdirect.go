package tlsdirect

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	maxTLSObservationPackets = 32
	maxTLSRecordLen          = 0x4000 + 0x0800
	serverHelloScanTailLen   = 8
)

var directMarker = []byte{0x00, 's', 's', '-', 'r', 'u', 's', 't', '-', 't', 'l', 's', '-', 'd', 'i', 'r', 'e', 'c',
	't', '-', 'v', '1', 0xff}

type State struct {
	packetsSeen               int
	packetsLeftToInspect      int
	tlsSeen                   bool
	handshakeSeen             bool
	clientHelloSeen           bool
	serverHelloSeen           bool
	tls12OrAbove              bool
	tls13Seen                 bool
	handshakeConfirmed        bool
	invalidTLS                bool
	switched                  bool
	remainingServerHelloBytes int
	serverHelloScanTail       []byte
}

func (s *State) Observe(data []byte) {
	s.ensureInitialized()
	if len(data) == 0 {
		return
	}

	if s.packetsLeftToInspect == 0 && s.remainingServerHelloBytes == 0 {
		return
	}

	s.packetsSeen++
	if s.packetsLeftToInspect > 0 {
		s.packetsLeftToInspect--
	}

	if s.invalidTLS || s.switched {
		return
	}

	for pos := 0; pos < len(data) && s.shouldContinueObserving(); {
		if s.remainingServerHelloBytes > 0 {
			consumed := s.consumeServerHelloBytes(data[pos:])
			pos += consumed
			continue
		}

		if len(data)-pos < 5 {
			return
		}

		recordType := data[pos]
		major, minor := data[pos+1], data[pos+2]
		if !isTLSRecordVersion(major, minor) {
			return
		}

		recordLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if recordLen > maxTLSRecordLen {
			s.invalidTLS = true
			return
		}

		totalLen := 5 + recordLen
		availableLen := len(data) - pos
		available := availableLen
		if available > totalLen {
			available = totalLen
		}
		record := data[pos : pos+available]
		s.processRecord(recordType, minor, record, totalLen, available == totalLen)
		pos += available

		if available < totalLen {
			return
		}
	}
}

func (s *State) ShouldSwitchToDirect(data []byte) bool {
	s.Observe(data)
	directReady := s.handshakeConfirmed && !s.invalidTLS && s.serverHelloSeen && (s.tls13Seen || s.tls12OrAbove)
	decision := !s.switched && directReady && IsCompleteTLSApplicationData(data)
	if decision {
		s.switched = true
	}
	return decision
}

func (s *State) ensureInitialized() {
	if s.packetsSeen == 0 && s.packetsLeftToInspect == 0 && s.remainingServerHelloBytes == 0 && !s.tlsSeen &&
		!s.handshakeSeen && !s.clientHelloSeen && !s.serverHelloSeen && !s.tls12OrAbove && !s.tls13Seen &&
		!s.handshakeConfirmed && !s.invalidTLS && !s.switched && len(s.serverHelloScanTail) == 0 {
		s.packetsLeftToInspect = maxTLSObservationPackets
	}
}

func (s *State) shouldContinueObserving() bool {
	return !s.handshakeConfirmed && !s.invalidTLS && (s.remainingServerHelloBytes > 0 || s.packetsLeftToInspect > 0)
}

func (s *State) processRecord(recordType byte, minor byte, record []byte, totalLen int, isCompleteRecord bool) {
	s.tlsSeen = true
	if recordType != 0x16 {
		return
	}

	s.handshakeSeen = true
	s.tls12OrAbove = minor >= 0x03
	if len(record) < 6 {
		return
	}

	handshakeType := record[5]
	switch handshakeType {
	case 0x01:
		s.clientHelloSeen = true
	case 0x02:
		s.serverHelloSeen = true
		s.tls12OrAbove = minor >= 0x03
		s.remainingServerHelloBytes = totalLen
		s.serverHelloScanTail = s.serverHelloScanTail[:0]
		consumed := s.consumeServerHelloBytes(record)
		if consumed < len(record) || !isCompleteRecord {
			return
		}
	}
}

func (s *State) consumeServerHelloBytes(data []byte) int {
	if s.remainingServerHelloBytes == 0 || len(data) == 0 {
		return 0
	}

	consume := s.remainingServerHelloBytes
	if consume > len(data) {
		consume = len(data)
	}
	s.scanServerHelloBytes(data[:consume])
	s.remainingServerHelloBytes -= consume
	if s.remainingServerHelloBytes == 0 {
		s.handshakeConfirmed = s.serverHelloSeen && s.tlsSeen
		s.serverHelloScanTail = s.serverHelloScanTail[:0]
	}
	return consume
}

func (s *State) scanServerHelloBytes(data []byte) {
	if len(data) == 0 {
		return
	}

	if !s.tls13Seen {
		combined := make([]byte, len(s.serverHelloScanTail)+len(data))
		copy(combined, s.serverHelloScanTail)
		copy(combined[len(s.serverHelloScanTail):], data)
		if tls13SupportedVersionsSeen(combined) {
			s.tls13Seen = true
		}
		s.updateServerHelloScanTail(combined)
		return
	}

	s.updateServerHelloScanTail(data)
}

func (s *State) updateServerHelloScanTail(data []byte) {
	keep := len(data)
	if keep > serverHelloScanTailLen {
		keep = serverHelloScanTailLen
	}
	if cap(s.serverHelloScanTail) < keep {
		s.serverHelloScanTail = make([]byte, keep)
	} else {
		s.serverHelloScanTail = s.serverHelloScanTail[:keep]
	}
	copy(s.serverHelloScanTail, data[len(data)-keep:])
}

func StripDirectMarker(data []byte) ([]byte, bool) {
	return bytes.CutPrefix(data, directMarker)
}

func MakeDirectPayload(data []byte) []byte {
	payload := make([]byte, len(directMarker)+len(data))
	copy(payload, directMarker)
	copy(payload[len(directMarker):], data)
	return payload
}

func MakeDirectMarkerPayload() []byte {
	payload := make([]byte, len(directMarker))
	copy(payload, directMarker)
	return payload
}

func Debugf(format string, args ...any) {
	file, err := os.OpenFile(
		filepath.Join(os.TempDir(), "mihomo-tlsdirect.log"),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND,
		0o600,
	)
	if err != nil {
		return
	}
	defer file.Close()
	_, _ = fmt.Fprintf(file, time.Now().Format(time.RFC3339Nano)+" "+format+"\n", args...)
}

func IsCompleteTLSApplicationData(data []byte) bool {
	pos := 0
	for pos < len(data) {
		if len(data)-pos < 5 {
			return false
		}
		if data[pos] != 0x17 || !isTLSRecordVersion(data[pos+1], data[pos+2]) {
			return false
		}
		recordLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		pos += 5
		if len(data)-pos < recordLen {
			return false
		}
		pos += recordLen
	}
	return pos == len(data)
}

func isTLSRecordVersion(major, minor byte) bool {
	return major == 0x03 && minor >= 0x01 && minor <= 0x04
}

func tls13SupportedVersionsSeen(data []byte) bool {
	for i := 0; i+4 <= len(data); {
		if data[i] == 0x00 && data[i+1] == 0x2b {
			extLen := int(binary.BigEndian.Uint16(data[i+2 : i+4]))
			extStart := i + 4
			extEnd := extStart + extLen
			if extEnd > len(data) {
				extEnd = len(data)
			}
			if bytes.Contains(data[extStart:extEnd], []byte{0x03, 0x04}) {
				return true
			}
			i = extEnd
		} else {
			i++
		}
	}
	return false
}
