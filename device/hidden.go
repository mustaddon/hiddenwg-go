package device

import (
	"encoding/binary"
	"math/rand/v2"
	"sync"
	"unsafe"
)

const (
	quicLen    = 2
	noizeLen   = 63
	HiddenSize = quicLen + noizeLen
)

var randPool = sync.Pool{
	New: func() any {
		return NewFastRand(rand.Uint64())
	},
}

func uintSlice(buffer []byte, len int) []uint32 {
	return unsafe.Slice((*uint32)(unsafe.Pointer(&buffer[0])), len)
}

func xorMac2(buffer []byte, zero uint32, mask []uint32) {
	ptr := uintSlice(buffer[len(buffer)-16:], 4)
	ptr[0] ^= zero ^ mask[4]
	ptr[1] ^= zero ^ mask[5]
	ptr[2] ^= zero ^ mask[6]
	ptr[3] ^= zero ^ mask[7]
}

func xorInit(buffer []byte, mask []uint32) {
	ptr := uintSlice(buffer, 2)
	zero := ptr[0] ^ mask[0]
	ptr[1] ^= zero ^ mask[1]
	xorMac2(buffer, zero, mask)
}

func xorResp(buffer []byte, mask []uint32) {
	ptr := uintSlice(buffer, 3)
	zero := ptr[0] ^ mask[0]
	ptr[1] ^= zero ^ mask[1]
	ptr[2] ^= zero ^ mask[2]
	xorMac2(buffer, zero, mask)
}

func xorCook(buffer []byte, mask []uint32) {
	ptr := uintSlice(buffer, 2)
	zero := ptr[0] ^ mask[0]
	ptr[1] ^= zero ^ mask[1]
}

func xorData(buffer []byte, mask []uint32) {
	ptr := uintSlice(buffer, 4)
	zero := ptr[0] ^ mask[0]
	ptr[1] ^= zero ^ mask[1]
	ptr[2] ^= zero ^ mask[2]
	ptr[3] ^= zero ^ mask[3]
}

func xorHead(buffer []byte, mask []byte) {
	buffer[0] = (buffer[0] & 0xF0) | ((buffer[0] ^ mask[3]) & 0x0F)
	buffer[1] ^= mask[7]
}

func hiddenLen(val byte) int {
	return int(val & noizeLen)
}

func removeHidden(buffer []byte, device *Device) int {
	if len(buffer) < MinMessageSize {
		return -1
	}

	mask := device.staticIdentity.publicKey[:]
	xorHead(buffer, mask)

	if (buffer[0] & 0xE0) != 0x40 {
		return -1
	}

	msgType := uint32(0)
	hlen := int(0)

	if buffer[0]&1 == 0 {
		msgType = MessageTransportType
		xorData(buffer, uintSlice(mask, 8))
	} else {
		msgType = uint32(buffer[1] >> 6)
		hlen = quicLen + hiddenLen(buffer[1])
		buffer = buffer[hlen:]

		switch msgType {
		case MessageInitiationType:
			xorInit(buffer, uintSlice(mask, 8))
		case MessageResponseType:
			xorResp(buffer, uintSlice(mask, 8))
		case MessageCookieReplyType:
			xorCook(buffer, uintSlice(mask, 8))
		case 0:
			msgType = MessageTransportType
			xorData(buffer, uintSlice(mask, 8))
		}
	}

	binary.LittleEndian.PutUint32(buffer, msgType)

	return hlen
}

func applyHidden(packet []byte, msgType uint32, peer *Peer) []byte {
	rng := randPool.Get().(*FastRand)
	defer randPool.Put(rng)

	mask := peer.handshake.remoteStatic[:]
	r := rng.Uint64()
	binary.LittleEndian.PutUint32(packet, uint32(r>>32))

	if msgType == MessageTransportType && len(packet) > 896 {
		packet[0] = (packet[0] & 0x1E) | 0x40
		xorData(packet, uintSlice(mask, 8))
		xorHead(packet, mask)
		return packet
	}

	hlen := hiddenLen(byte(r))
	qlen := quicLen + hlen
	plen := len(packet)

	var quic []byte
	if cap(packet) >= plen+qlen {
		quic = packet[:plen+qlen]
	} else {
		quic = make([]byte, plen+qlen)
	}

	copy(quic[qlen:], packet[:plen])
	rng.randBytes(quic[quicLen:], hlen)

	quic[0] = (byte(r>>16) & 0x1E) | 0x41
	quic[1] = byte(msgType<<6) | byte(hlen)

	switch msgType {
	case MessageTransportType:
		xorData(quic[qlen:], uintSlice(mask, 8))
	case MessageInitiationType:
		xorInit(quic[qlen:], uintSlice(mask, 8))
	case MessageResponseType:
		xorResp(quic[qlen:], uintSlice(mask, 8))
	case MessageCookieReplyType:
		xorCook(quic[qlen:], uintSlice(mask, 8))
	}

	xorHead(quic, mask)
	return quic
}

type FastRand struct {
	state uint64
}

func NewFastRand(seed uint64) *FastRand {
	seed += 0x9e3779b97f4a7c15
	seed = (seed ^ (seed >> 30)) * 0xbf58476d1ce4e5b9
	seed = (seed ^ (seed >> 27)) * 0x94d049bb133111eb
	seed ^= seed >> 31

	if seed == 0 {
		seed = 1
	}
	return &FastRand{state: seed}
}

func (r *FastRand) Uint64() uint64 {
	x := r.state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	r.state = x
	return x
}

func (r *FastRand) randBytes(packet []byte, hlen int) {
	if hlen > len(packet) {
		hlen = len(packet)
	}
	if hlen <= 0 {
		return
	}

	x := r.state
	i := 0

	for ; i <= hlen-8; i += 8 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17

		*(*uint64)(unsafe.Add(unsafe.Pointer(&packet[0]), i)) = x
	}

	if i < hlen {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17

		rem := x
		for ; i < hlen; i++ {
			packet[i] = byte(rem)
			rem >>= 8
		}
	}

	r.state = x
}
