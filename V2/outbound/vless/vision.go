// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

package vless

import (
	"bytes"
	gotls "crypto/tls"
	"errors"
	"fmt"
	"net"
	"reflect"
	"unsafe"

	"github.com/xtls/xray-core/transport/internet/reality"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// Vision (XTLS flow control) merges what the outer TLS connection has already read from the socket into the stream
// when it switches to copying bytes straight between the socket and the application, and for that it needs the two
// buffers inside the TLS connection: input (decrypted, not yet consumed) and rawInput (read from the socket, not yet
// decrypted). Neither is exported by crypto/tls or uTLS; Xray points into them with reflect and unsafe, and so do we.
// The checks below make a layout that moved a refusal to start Vision rather than memory corruption, and
// canary_test.go runs the whole switch against a real server so that a change in meaning is noticed as well.
//
// Adapted from Xray-core proxy/vless/outbound/outbound.go Process (MPL-2.0).

var (
	readerType = reflect.TypeFor[bytes.Reader]()
	bufferType = reflect.TypeFor[bytes.Buffer]()
)

// tlsBuffers returns the input and rawInput buffers of the TLS connection under a Vision flow, and the socket under it.
func tlsBuffers(secured net.Conn) (input *bytes.Reader, rawInput *bytes.Buffer, socket net.Conn, err error) {
	var (
		inner any
		ver   uint16
	)
	switch c := secured.(type) {
	case *xtls.Conn:
		inner, ver, socket = c.Conn, c.ConnectionState().Version, c.NetConn()
	case *xtls.UConn:
		inner, ver, socket = c.Conn, c.ConnectionState().Version, c.NetConn()
	case *reality.UConn:
		inner, ver, socket = c.Conn, c.ConnectionState().Version, c.NetConn()
	default:
		return nil, nil, nil, fmt.Errorf("Vision needs TLS or Reality, got %T", secured)
	}
	if ver != gotls.VersionTLS13 {
		return nil, nil, nil, errors.New("Vision needs the outer connection to be TLS 1.3")
	}
	rv := reflect.ValueOf(inner)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return nil, nil, nil, errors.New("Vision: unexpected TLS connection")
	}
	in, ok1 := fieldPointer(rv, "input", readerType)
	raw, ok2 := fieldPointer(rv, "rawInput", bufferType)
	if !ok1 || !ok2 {
		return nil, nil, nil, errors.New("Vision: the TLS library's connection layout changed")
	}
	return (*bytes.Reader)(in), (*bytes.Buffer)(raw), socket, nil
}

// fieldPointer is the address of the named field of the struct p points to, when it has the wanted type.
func fieldPointer(p reflect.Value, name string, want reflect.Type) (unsafe.Pointer, bool) {
	f, ok := p.Type().Elem().FieldByName(name)
	if !ok || f.Type != want {
		return nil, false
	}
	return unsafe.Add(p.UnsafePointer(), f.Offset), true
}
