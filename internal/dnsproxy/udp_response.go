package dnsproxy

import "encoding/binary"

const (
	dnsUDPClassicSize = 512
	dnsUDPMaxSize     = 1232 // IPv6 minimum MTU less the IPv6 and UDP headers.
	dnsTypeOPT        = 41
	dnsTypeTSIG       = 250
	dnsTypeSIG        = 24
	ednsPadding       = 12
)

// limitUDPResponse operates on the client-facing copy. The resolver keeps the
// full packet for cache hits, coalesced requests and subsequent TCP retries.
func limitUDPResponse(query, response []byte) []byte {
	if len(response) <= dnsUDPClassicSize {
		return response
	}
	request := inspectDNSUDP(query)
	limit := dnsUDPClassicSize
	if request.optData != 0 {
		advertised := int(binary.BigEndian.Uint16(query[request.optData-8:]))
		limit = min(dnsUDPMaxSize, max(dnsUDPClassicSize, advertised))
	}
	if len(response) <= limit || request.signed {
		return response
	}
	upstream := inspectDNSUDP(response)
	if upstream.signed {
		return response // Editing a TSIG or SIG(0) message invalidates its signature.
	}
	var options []byte
	if request.optData != 0 && upstream.optData != 0 {
		original := response[upstream.optData:upstream.optEnd]
		var validOptions bool
		options, validOptions = omitEDNSPadding(original)
		// Only shorten an OPT at the end of the packet in-place on the wire.
		// Existing resource offsets and compression pointers stay valid.
		if validOptions && upstream.optEnd == len(response) && len(options) < len(original) && upstream.optData+len(options) <= limit {
			trimmed := make([]byte, upstream.optData+len(options))
			copy(trimmed, response[:upstream.optData])
			copy(trimmed[upstream.optData:], options)
			binary.BigEndian.PutUint16(trimmed[upstream.optData-2:], uint16(len(options)))
			return trimmed
		}
	}

	// Copy the original uncompressed question. Offsets in resource records
	// cannot be reused when composing a minimum truncated answer.
	optSize := 0
	if request.optData != 0 {
		optSize = 11
	}
	questionEnd := request.questionEnd
	if questionEnd < 12 || questionEnd+optSize > limit {
		questionEnd = 12
	}
	if questionEnd+optSize+len(options) > limit {
		options = nil
	}
	body := make([]byte, questionEnd+optSize+len(options))
	copy(body[:4], response[:4])
	body[2] |= 0x02 // TC
	if questionEnd > 12 {
		body[5] = 1
		copy(body[12:questionEnd], query[12:questionEnd])
	}
	if optSize != 0 {
		body[11] = 1
		edns := body[questionEnd:]
		edns[2] = dnsTypeOPT
		binary.BigEndian.PutUint16(edns[3:5], dnsUDPMaxSize)
		flags := binary.BigEndian.Uint32(query[request.optData-6:]) & 0x8000 // DO
		if upstream.optData != 0 {
			// Preserve the extended RCODE and version, plus the defined DO flag.
			flags = binary.BigEndian.Uint32(response[upstream.optData-6:]) & 0xffff8000
		}
		binary.BigEndian.PutUint32(edns[5:9], flags)
		binary.BigEndian.PutUint16(edns[9:11], uint16(len(options)))
		copy(edns[11:], options)
	}
	return body
}

type dnsUDPMetadata struct {
	questionEnd int
	optData     int
	optEnd      int
	signed      bool
}

// The ordinary resolver has already validated declared sections. Walk only
// packet boundaries here, without decoding names, adding records or allocating.
func inspectDNSUDP(message []byte) dnsUDPMetadata {
	var metadata dnsUDPMetadata
	if len(message) < 12 || message[4] != 0 || message[5] > 1 {
		return metadata
	}
	offset := 12
	if message[5] == 1 {
		end, ok := skipName(message, offset)
		if !ok || end+4 > len(message) {
			return metadata
		}
		offset = end + 4
	}
	metadata.questionEnd = offset
	additional := int(binary.BigEndian.Uint16(message[10:12]))
	if additional == 0 {
		return metadata
	}
	core := int(binary.BigEndian.Uint16(message[6:8])) + int(binary.BigEndian.Uint16(message[8:10]))
	var optCount int
	for i := 0; i < core+additional; i++ {
		owner := offset
		fields, ok := skipName(message, owner)
		if !ok || fields+10 > len(message) {
			return dnsUDPMetadata{questionEnd: metadata.questionEnd}
		}
		rdata := fields + 10
		offset = rdata + int(binary.BigEndian.Uint16(message[fields+8:]))
		if offset > len(message) {
			return dnsUDPMetadata{questionEnd: metadata.questionEnd}
		}
		if i < core {
			continue
		}
		switch binary.BigEndian.Uint16(message[fields:]) {
		case dnsTypeOPT:
			optCount++
			if message[owner] == 0 {
				metadata.optData, metadata.optEnd = rdata, offset
			}
		case dnsTypeTSIG:
			metadata.signed = true
		case dnsTypeSIG:
			metadata.signed = metadata.signed || offset-rdata >= 2 && binary.BigEndian.Uint16(message[rdata:]) == 0
		}
	}
	if optCount != 1 {
		metadata.optData, metadata.optEnd = 0, 0
	}
	return metadata
}

func omitEDNSPadding(options []byte) ([]byte, bool) {
	var kept []byte
	for start := 0; start < len(options); {
		if start+4 > len(options) {
			return nil, false
		}
		end := start + 4 + int(binary.BigEndian.Uint16(options[start+2:]))
		if end > len(options) {
			return nil, false
		}
		if binary.BigEndian.Uint16(options[start:]) == ednsPadding {
			if kept == nil {
				kept = append(make([]byte, 0, len(options)-(end-start)), options[:start]...)
			}
		} else if kept != nil {
			kept = append(kept, options[start:end]...)
		}
		start = end
	}
	if kept != nil {
		return kept, true
	}
	return options, true
}
