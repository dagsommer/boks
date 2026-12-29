package main

import (
	"net"
	"sync"
)

// object kinds
const (
	kDisplay = iota + 1
	kRegistry
	kSeat
	kManager
	kDevice
	kSource
	kOffer
)

const (
	nameSeat    = 1
	nameManager = 2
)

type conn struct {
	c       *net.UnixConn
	h       host
	objs    map[uint32]int
	wmu     sync.Mutex
	nextOff uint32
}

func serve(c *net.UnixConn, h host) {
	defer c.Close()
	s := &conn{c: c, h: h, objs: map[uint32]int{1: kDisplay}, nextOff: 0xff000000}
	r := newReader(c)
	for {
		m, err := r.next()
		if err != nil {
			return
		}
		s.handle(m)
	}
}

func (s *conn) send(b []byte) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.c.Write(b)
}

func (s *conn) handle(m message) {
	defer m.closeFDs()
	debugf("obj=%d(kind %d) op=%d args=%d fds=%d", m.obj, s.objs[m.obj], m.opcode, len(m.args), len(m.fds))
	a := &argReader{b: m.args}
	switch s.objs[m.obj] {
	case kDisplay:
		switch m.opcode {
		case 0: // sync(callback)
			cb := a.u32()
			s.send(event(cb, 0, uint32(0))) // callback.done
			s.send(event(1, 1, cb))         // display.delete_id
		case 1: // get_registry
			id := a.u32()
			s.objs[id] = kRegistry
			s.send(event(id, 0, uint32(nameSeat), "wl_seat", uint32(2)))
			s.send(event(id, 0, uint32(nameManager), "zwlr_data_control_manager_v1", uint32(2)))
		}
	case kRegistry:
		if m.opcode == 0 { // bind(name, interface, version, id)
			name := a.u32()
			a.str()
			a.u32()
			id := a.u32()
			if a.bad {
				return
			}
			switch name {
			case nameSeat:
				s.objs[id] = kSeat
				s.send(event(id, 0, uint32(0))) // capabilities: none
				s.send(event(id, 1, "seat0"))   // name
			case nameManager:
				s.objs[id] = kManager
			}
		}
	case kSeat:
		// get_pointer/keyboard/touch are not offered, so a well-behaved client sends none.
	case kManager:
		switch m.opcode {
		case 0: // create_data_source
			s.objs[a.u32()] = kSource
		case 1: // get_data_device(id, seat)
			id := a.u32()
			s.objs[id] = kDevice
			s.announce(id)
		}
	case kDevice:
		// set_selection / set_primary_selection: accepted and ignored. Nothing in the guest
		// writes the host clipboard.
	case kSource:
		// offer(mime), destroy: nothing to keep.
	case kOffer:
		if m.opcode == 0 { // receive(mime, fd)
			mime := a.str()
			if len(m.fds) == 0 {
				return
			}
			fd := m.fds[0]
			m.fds = m.fds[1:]
			go s.deliver(mime, fd)
		}
	}
	if m.opcode == 1 {
		switch s.objs[m.obj] {
		case kOffer, kDevice, kSource: // destroy
			delete(s.objs, m.obj)
			s.send(event(1, 1, m.obj)) // display.delete_id
		}
	}
}

// announce tells a new data device what is on the clipboard: an offer carrying its types, then
// selection naming it, or no selection at all when there is no image.
func (s *conn) announce(dev uint32) {
	types := s.h.types()
	debugf("announce: types=%v", types)
	if len(types) == 0 {
		s.send(event(dev, 1, uint32(0))) // selection: none
		s.send(event(dev, 3, uint32(0))) // primary_selection: none
		return
	}
	off := s.nextOff
	s.nextOff++
	s.objs[off] = kOffer
	s.send(event(dev, 0, off)) // data_offer(new_id)
	for _, t := range types {
		s.send(event(off, 0, t)) // offer(mime)
	}
	s.send(event(dev, 1, off))
	s.send(event(dev, 3, uint32(0)))
}

func (s *conn) deliver(mime string, fd int) {
	if mime != "image/png" {
		writeFD(fd, nil)
		return
	}
	data, err := s.h.image()
	if err != nil {
		data = nil
	}
	writeFD(fd, data)
}
