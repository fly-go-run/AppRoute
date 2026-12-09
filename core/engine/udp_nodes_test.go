package engine

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net"

	"sync"
	"sync/atomic"
	"testing"
)

// A local Shadowsocks (AEAD, aes-256-gcm) UDP server: it decrypts each datagram, sends the payload to the address inside
// it from one socket per client, and returns replies encrypted with the reply's source as the address.
// packets counts the datagrams it received from clients.
func ssUDPServer(t *testing.T, password string) (port int, packets *atomic.Int32) {
	t.Helper()
	const keyLen = 32
	// EVP_BytesToKey(md5), the shadowsocks master key.
	var key, prev []byte
	for len(key) < keyLen {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		key = append(key, prev...)
	}
	key = key[:keyLen]
	aead := func(salt []byte) cipher.AEAD {
		sub, err := hkdf.Key(sha1.New, key, salt, "ss-subkey", keyLen)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := aes.NewCipher(sub)
		g, _ := cipher.NewGCM(block)
		return g
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	packets = new(atomic.Int32)
	var mu sync.Mutex
	upstream := map[string]*net.UDPConn{}
	go func() {
		buf := make([]byte, 70000)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < keyLen+16 {
				continue
			}
			plain, err := aead(buf[:keyLen]).Open(nil, make([]byte, 12), buf[keyLen:n], nil)
			if err != nil || len(plain) < 7 || plain[0] != 1 { // IPv4 destinations only in this server
				continue
			}
			packets.Add(1)
			dst := &net.UDPAddr{IP: net.IP(plain[1:5]), Port: int(binary.BigEndian.Uint16(plain[5:7]))}
			mu.Lock()
			up := upstream[from.String()]
			if up == nil {
				up, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					mu.Unlock()
					continue
				}
				upstream[from.String()] = up
				go func(client net.Addr) {
					rb := make([]byte, 70000)
					for {
						m, src, err := up.ReadFromUDP(rb)
						if err != nil {
							return
						}
						reply := append([]byte{1}, src.IP.To4()...)
						reply = binary.BigEndian.AppendUint16(reply, uint16(src.Port))
						reply = append(reply, rb[:m]...)
						salt := make([]byte, keyLen)
						_, _ = rand.Read(salt)
						out := aead(salt).Seal(salt, make([]byte, 12), reply, nil)
						_, _ = pc.WriteTo(out, client)
					}
				}(from)
			}
			mu.Unlock()
			_, _ = up.WriteToUDP(plain[7:], dst)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, packets
}

func ssLink(port int, name string) string {
	return fmt.Sprintf("ss://YWVzLTI1Ni1nY206c2VjcmV0cHc@127.0.0.1:%d#%s", port, name) // aes-256-gcm / "secretpw"
}

type udpRelayHandler struct{ sessions *atomic.Int32 }
