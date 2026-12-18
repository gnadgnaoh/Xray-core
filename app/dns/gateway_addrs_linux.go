package dns

import (
	"encoding/binary"
	stdnet "net"
	"syscall"
	"time"
	"unsafe"
)

const (
	ifaceIoctlGetName  = 0x8910 // SIOCGIFNAME
	ifaceIoctlGetFlags = 0x8913 // SIOCGIFFLAGS
	ifaceIfreqSize     = 40     // >= sizeof(struct ifreq) on every ABI
	ifaceIfaFTentative = 0x40   // IFA_F_TENTATIVE
)

func ifaceIoctl(fd int, req uintptr, ifr *[ifaceIfreqSize]byte) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return errno
	}
	return nil
}

// netlinkRIBNoBind is syscall.NetlinkRIB without the bind(2) call.
//
// Android 11+ (target SDK 30+) denies bind() on a NETLINK_ROUTE socket to apps
// (SELinux, netlink_route_socket), which is what makes net.Interfaces and
// syscall.NetlinkRIB fail with "netlinkrib: permission denied". bionic's
// getifaddrs never binds: the kernel auto-binds the socket on the first
// sendto(), and a RTM_GETADDR dump is still allowed. Do the same here.
func netlinkRIBNoBind(proto, family int) ([]byte, error) {
	s, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(s)

	tv := syscall.NsecToTimeval(int64(3 * time.Second))
	_ = syscall.SetsockoptTimeval(s, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	// struct nlmsghdr + struct rtgenmsg (1 byte, padded to NLMSG_ALIGN).
	const seq = 1
	req := make([]byte, syscall.NLMSG_HDRLEN+4)
	binary.NativeEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:6], uint16(proto))
	binary.NativeEndian.PutUint16(req[6:8], syscall.NLM_F_DUMP|syscall.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(req[8:12], seq)
	req[syscall.NLMSG_HDRLEN] = byte(family)
	if err := syscall.Sendto(s, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}

	// The kernel picked our port id when it auto-bound on sendto.
	var lpid uint32
	if sa, err := syscall.Getsockname(s); err == nil {
		if nl, ok := sa.(*syscall.SockaddrNetlink); ok {
			lpid = nl.Pid
		}
	}

	var tab []byte
	buf := make([]byte, syscall.Getpagesize())
	for {
		n, _, err := syscall.Recvfrom(s, buf, 0)
		if err != nil {
			return nil, err
		}
		if n < syscall.NLMSG_HDRLEN {
			return nil, syscall.EINVAL
		}
		chunk := buf[:n]
		tab = append(tab, chunk...)
		msgs, err := syscall.ParseNetlinkMessage(chunk)
		if err != nil {
			return nil, err
		}
		for i := range msgs {
			m := &msgs[i]
			if m.Header.Seq != seq || (lpid != 0 && m.Header.Pid != lpid) {
				continue
			}
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return tab, nil
			case syscall.NLMSG_ERROR:
				if len(m.Data) >= 4 {
					if code := int32(binary.NativeEndian.Uint32(m.Data[:4])); code != 0 {
						return nil, syscall.Errno(-code)
					}
				}
				return nil, syscall.EINVAL
			}
		}
	}
}

// listIfaceAddrsFallback lists addresses without RTM_GETLINK and without bind(),
// the way bionic's getifaddrs does on Android 11+: RTM_GETADDR for the
// addresses, then the interface name and flags from the index through ioctl.
func listIfaceAddrsFallback() ([]ifaceAddr, error) {
	rib, err := netlinkRIBNoBind(syscall.RTM_GETADDR, syscall.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)

	type ifaceInfo struct {
		name string
		up   bool
	}
	infos := make(map[uint32]*ifaceInfo)
	lookup := func(index uint32) *ifaceInfo {
		if info, ok := infos[index]; ok {
			return info
		}
		var ifr [ifaceIfreqSize]byte
		binary.NativeEndian.PutUint32(ifr[16:20], index)
		var info *ifaceInfo
		if ifaceIoctl(fd, ifaceIoctlGetName, &ifr) == nil {
			n := 0
			for n < 16 && ifr[n] != 0 {
				n++
			}
			info = &ifaceInfo{name: string(ifr[:n])}
			var fr [ifaceIfreqSize]byte
			copy(fr[:16], ifr[:16])
			if ifaceIoctl(fd, ifaceIoctlGetFlags, &fr) == nil {
				flags := binary.NativeEndian.Uint16(fr[16:18])
				// A loopback interface is never "this device" for a client.
				info.up = flags&syscall.IFF_UP != 0 && flags&syscall.IFF_LOOPBACK == 0
			}
		}
		infos[index] = info
		return info
	}

	var out []ifaceAddr
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Type == syscall.NLMSG_DONE {
			break
		}
		if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		ifam := (*syscall.IfAddrmsg)(unsafe.Pointer(&m.Data[0]))
		if ifam.Flags&ifaceIfaFTentative != 0 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			continue
		}
		var local, addr stdnet.IP
		for _, a := range attrs {
			if len(a.Value) != stdnet.IPv4len && len(a.Value) != stdnet.IPv6len {
				continue
			}
			switch a.Attr.Type {
			case syscall.IFA_LOCAL:
				local = stdnet.IP(append([]byte(nil), a.Value...))
			case syscall.IFA_ADDRESS:
				addr = stdnet.IP(append([]byte(nil), a.Value...))
			}
		}
		ip := addr
		if local != nil { // IPv4: IFA_ADDRESS is the peer on a point-to-point link
			ip = local
		}
		if ip == nil {
			continue
		}
		info := lookup(ifam.Index)
		if info == nil || !info.up {
			continue
		}
		out = append(out, ifaceAddr{info.name, ip})
	}
	return out, nil
}
