package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

type fakeHost struct {
	t   []string
	img []byte
}

func (f fakeHost) types() []string        { return f.t }
func (f fakeHost) image() ([]byte, error) { return f.img, nil }

func pair(t *testing.T, h host) *net.UnixConn {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "sock")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.UnixConn)
	}
	client, server := mk(fds[0]), mk(fds[1])
	go serve(server, h)
	t.Cleanup(func() { client.Close() })
	return client
}

func req(obj uint32, opcode uint16, args ...any) []byte { return event(obj, opcode, args...) }

func readMsg(t *testing.T, c *net.UnixConn) message {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatalf("reading an event: %v", err)
	}
	w := binary.LittleEndian.Uint32(hdr[4:])
	body := make([]byte, int(w>>16)-8)
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	return message{obj: binary.LittleEndian.Uint32(hdr), opcode: uint16(w), args: body}
}

// bind connects as a client would: registry, both globals, then a data device. It returns the
// device's first events.
func connect(t *testing.T, c *net.UnixConn) {
	t.Helper()
	c.Write(req(1, 1, uint32(2))) // get_registry -> id 2
	var mgr uint32
	for i := 0; i < 2; i++ {
		m := readMsg(t, c)
		a := &argReader{b: m.args}
		name := a.u32()
		if iface := a.str(); iface == "zwlr_data_control_manager_v1" {
			mgr = name
		}
	}
	if mgr == 0 {
		t.Fatal("the data-control manager was not advertised")
	}
	c.Write(req(2, 0, mgr, "zwlr_data_control_manager_v1", uint32(2), uint32(3)))
	c.Write(req(2, 0, uint32(1), "wl_seat", uint32(2), uint32(4)))
	readMsg(t, c)                            // seat capabilities
	readMsg(t, c)                            // seat name
	c.Write(req(3, 1, uint32(5), uint32(4))) // get_data_device(id 5, seat 4)
}

func TestImageIsOfferedAndReadable(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{7}, 100000)...)
	c := pair(t, fakeHost{t: []string{"image/png"}, img: png})
	connect(t, c)

	m := readMsg(t, c) // data_offer(new_id)
	if m.obj != 5 || m.opcode != 0 {
		t.Fatalf("first event = obj %d op %d, want data_offer on the device", m.obj, m.opcode)
	}
	off := (&argReader{b: m.args}).u32()
	m = readMsg(t, c) // offer(mime)
	if m.obj != off || m.opcode != 0 || (&argReader{b: m.args}).str() != "image/png" {
		t.Fatalf("second event wrong: %+v", m)
	}
	m = readMsg(t, c) // selection(offer)
	if m.obj != 5 || m.opcode != 1 || (&argReader{b: m.args}).u32() != off {
		t.Fatalf("selection event wrong: %+v", m)
	}

	r, w, _ := os.Pipe()
	defer r.Close()
	oob := syscall.UnixRights(int(w.Fd()))
	if _, _, err := c.WriteMsgUnix(req(off, 0, "image/png"), oob, nil); err != nil {
		t.Fatal(err)
	}
	w.Close()
	r.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(r)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if !bytes.Equal(got, png) {
		t.Fatalf("read %d bytes, want the %d-byte image", len(got), len(png))
	}
}

func TestNoImageMeansNoSelection(t *testing.T) {
	c := pair(t, fakeHost{})
	connect(t, c)
	m := readMsg(t, c)
	if m.obj != 5 || m.opcode != 1 || (&argReader{b: m.args}).u32() != 0 {
		t.Fatalf("with nothing on the clipboard want selection(none), got %+v", m)
	}
}

func TestSettingASelectionIsIgnored(t *testing.T) {
	c := pair(t, fakeHost{})
	connect(t, c)
	readMsg(t, c)
	readMsg(t, c)                    // selection, primary_selection
	c.Write(req(3, 0, uint32(6)))    // create_data_source
	c.Write(req(6, 0, "text/plain")) // offer
	c.Write(req(5, 0, uint32(6)))    // set_selection
	c.Write(req(1, 0, uint32(7)))    // sync
	m := readMsg(t, c)
	if m.obj != 7 {
		t.Fatalf("the server stopped answering after a copy: %+v", m)
	}
}
