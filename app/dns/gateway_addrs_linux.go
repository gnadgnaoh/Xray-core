package dns

import (
	"encoding/binary"
	stdnet "net"
	"syscall"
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

// listIfaceAddrsFallback lists addresses without RTM_GETLINK, the way bionic's
// getifaddrs does on Android 11+: RTM_GETADDR for the addresses, then the
// interface name and flags from the index through ioctl.
func listIfaceAddrsFallback() ([]ifaceAddr, error) {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_UNSPEC)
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
