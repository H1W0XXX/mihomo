package tlsdirect

import (
	"bytes"
	"encoding/binary"
)

const maxEncryptedPacketsBeforeDirect = 20

var directMarker = []byte{0x00, 's', 's', '-', 'r', 'u', 's', 't', '-', 't', 'l', 's', '-', 'd', 'i', 'r', 'e', 'c', 't', '-', 'v', '1', 0xff}

type State struct {
	packetsSeen int
	tlsSeen     bool
	tls13Seen   bool
}

func (s *State) Observe(data []byte) {
	if len(data) == 0 {
		return
	}

	s.packetsSeen++

	if len(data) < 6 || data[1] != 0x03 {
		return
	}

	switch data[0] {
	case 0x16:
		handshakeType := data[5]
		if handshakeType == 0x01 {
			s.tlsSeen = true
		} else if handshakeType == 0x02 {
			s.tlsSeen = true
			if serverHelloHasTLS13SupportedVersions(data) {
				s.tls13Seen = true
			}
		}
	case 0x17:
		if isTLSRecordVersion(data[1], data[2]) && s.tlsSeen && s.packetsSeen >= maxEncryptedPacketsBeforeDirect {
			return
		}
	}
}

func (s *State) ShouldSwitchToDirect(data []byte) bool {
	s.Observe(data)
	return s.tlsSeen && IsCompleteTLSApplicationData(data) && (s.tls13Seen || s.packetsSeen >= maxEncryptedPacketsBeforeDirect)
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

func serverHelloHasTLS13SupportedVersions(data []byte) bool {
	if len(data) < 5 {
		return false
	}

	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	end := len(data)
	if limit := 5 + recordLen; limit < end {
		end = limit
	}

	target := []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	for i := 0; i+len(target) <= end; i++ {
		if bytes.Equal(data[i:i+len(target)], target) {
			return true
		}
	}
	return false
}
