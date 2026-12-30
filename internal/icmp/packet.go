package icmp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
)

const (
	echoRequest = 8
	echoReply   = 0
	echoHeader  = 8
	epochSize   = 16
	headerSize  = 4 + epochSize + 8
	tagSize     = 16
	magic       = "BHI1"
)

type sender struct {
	aead  cipher.AEAD
	epoch [epochSize]byte
	next  uint64
	kind  byte
}

func newSender(key [32]byte, kind byte) (sender, error) {
	s := sender{kind: kind}
	if _, err := rand.Read(s.epoch[:]); err != nil {
		return s, err
	}
	s.aead = sessionCipher(key, s.epoch, kind)
	return s, nil
}

func sessionCipher(key [32]byte, epoch [epochSize]byte, kind byte) cipher.AEAD {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("backhaul-v2 icmp v1"))
	mac.Write([]byte{kind})
	mac.Write(epoch[:])
	block, _ := aes.NewCipher(mac.Sum(nil))
	aead, _ := cipher.NewGCM(block)
	return aead
}

func packetNonce(seq uint64) [12]byte {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func (s *sender) packet(payload []byte, echoID uint32) ([]byte, error) {
	if s.next == math.MaxUint64 {
		return nil, errors.New("ICMP packet sequence exhausted")
	}
	s.next++
	packet := make([]byte, echoHeader+headerSize, echoHeader+headerSize+len(payload)+tagSize)
	packet[0] = s.kind
	if s.kind == echoRequest {
		echoID = uint32(binary.BigEndian.Uint16(s.epoch[:2]))<<16 | uint32(uint16(s.next))
	}
	binary.BigEndian.PutUint32(packet[4:8], echoID)
	header := packet[echoHeader:]
	copy(header, magic)
	copy(header[4:], s.epoch[:])
	binary.BigEndian.PutUint64(header[4+epochSize:], s.next)
	nonce := packetNonce(s.next)
	packet = s.aead.Seal(packet, nonce[:], payload, header)
	binary.BigEndian.PutUint16(packet[2:4], checksum(packet))
	return packet, nil
}

type receiveEpoch struct {
	id   [epochSize]byte
	aead cipher.AEAD
	high uint64
	seen uint64
}

type receiver struct {
	key    [32]byte
	kind   byte
	mtu    int
	epochs []receiveEpoch
}

func (r *receiver) open(packet []byte) (payload []byte, echoID uint32, ok bool) {
	const overhead = echoHeader + headerSize + tagSize
	if len(packet) < overhead || len(packet) > overhead+r.mtu ||
		packet[0] != r.kind || packet[1] != 0 || string(packet[echoHeader:echoHeader+4]) != magic ||
		checksum(packet) != 0 {
		return nil, 0, false
	}
	header := packet[echoHeader : echoHeader+headerSize]
	var id [epochSize]byte
	copy(id[:], header[4:])
	seq := binary.BigEndian.Uint64(header[4+epochSize:])
	if seq == 0 {
		return nil, 0, false
	}
	var session receiveEpoch
	index := len(r.epochs)
	for i, epoch := range r.epochs {
		if epoch.id == id {
			session, index = epoch, i
			break
		}
	}
	if session.aead == nil {
		session = receiveEpoch{id: id, aead: sessionCipher(r.key, id, r.kind)}
	}
	if seq <= session.high {
		delta := session.high - seq
		if delta >= 64 || session.seen&(1<<delta) != 0 {
			return nil, 0, false
		}
	}
	nonce := packetNonce(seq)
	payload, err := session.aead.Open(nil, nonce[:], packet[echoHeader+headerSize:], header)
	if err != nil {
		return nil, 0, false
	}
	if seq > session.high {
		session.seen <<= seq - session.high
		session.high = seq
	}
	session.seen |= 1 << (session.high - seq)
	if index < len(r.epochs) {
		copy(r.epochs[index:], r.epochs[index+1:])
		r.epochs = r.epochs[:len(r.epochs)-1]
	} else if len(r.epochs) == 4 {
		copy(r.epochs, r.epochs[1:])
		r.epochs = r.epochs[:3]
	}
	r.epochs = append(r.epochs, session)
	return payload, binary.BigEndian.Uint32(packet[4:8]), true
}

func checksum(packet []byte) uint16 {
	var sum uint32
	for len(packet) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(packet))
		packet = packet[2:]
	}
	if len(packet) == 1 {
		sum += uint32(packet[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + sum>>16
	}
	return ^uint16(sum)
}

func validIP(packet []byte, source, destination netip.Addr) bool {
	if len(packet) < 20 || packet[0]>>4 != 4 || packet[9] != 6 ||
		int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return false
	}
	headerLen := int(packet[0]&15) * 4
	return headerLen >= 20 && len(packet) >= headerLen+20 &&
		netip.AddrFrom4([4]byte(packet[12:16])) == source &&
		netip.AddrFrom4([4]byte(packet[16:20])) == destination
}
