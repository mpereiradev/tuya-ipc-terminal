package rtsp

import (
	"encoding/base64"
	"fmt"
	"sync"
)

const (
	hevcNALVPS         = 32
	hevcNALSPS         = 33
	hevcNALPPS         = 34
	hevcNALAggregation = 48
)

// hevcParameterSets keeps the latest VPS/SPS/PPS seen on the stream. Cameras
// only send them with keyframes, so a client joining a running stream would
// otherwise probe without knowing the resolution ("dimensions not set");
// advertising them in the SDP (RFC 7798 sprop-*) lets it decode right away.
type hevcParameterSets struct {
	mutex sync.RWMutex
	vps   []byte
	sps   []byte
	pps   []byte
}

func (h *hevcParameterSets) observe(payload []byte) {
	if len(payload) < 2 {
		return
	}

	if hevcNALType(payload) != hevcNALAggregation {
		h.store(payload)
		return
	}

	// Aggregation packet: 2-byte header, then [2-byte size][NAL unit]...
	for rest := payload[2:]; len(rest) > 2; {
		size := int(rest[0])<<8 | int(rest[1])
		if size == 0 || len(rest) < 2+size {
			return
		}
		h.store(rest[2 : 2+size])
		rest = rest[2+size:]
	}
}

func (h *hevcParameterSets) store(nal []byte) {
	if len(nal) < 2 {
		return
	}

	var target *[]byte
	switch hevcNALType(nal) {
	case hevcNALVPS:
		target = &h.vps
	case hevcNALSPS:
		target = &h.sps
	case hevcNALPPS:
		target = &h.pps
	default:
		return
	}

	h.mutex.Lock()
	*target = append((*target)[:0], nal...)
	h.mutex.Unlock()
}

// sprop returns the fmtp attributes for the cached parameter sets, or "" until
// all three have been seen.
func (h *hevcParameterSets) sprop() string {
	h.mutex.RLock()
	defer h.mutex.RUnlock()

	if h.vps == nil || h.sps == nil || h.pps == nil {
		return ""
	}

	return fmt.Sprintf("sprop-vps=%s;sprop-sps=%s;sprop-pps=%s",
		base64.StdEncoding.EncodeToString(h.vps),
		base64.StdEncoding.EncodeToString(h.sps),
		base64.StdEncoding.EncodeToString(h.pps))
}

func hevcNALType(nal []byte) byte {
	return (nal[0] >> 1) & 0x3f
}
