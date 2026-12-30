package icmp

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

func init() {
	openDevice = openTUN
}

func openTUN(ctx context.Context, settings Settings) (io.ReadWriteCloser, string, error) {
	ip, err := exec.LookPath("ip")
	if err != nil {
		return nil, "", fmt.Errorf("icmp transport requires iproute2: %w", err)
	}
	device, err := os.OpenFile("/dev/net/tun", os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var request [40]byte
	copy(request[:16], "bhicmp%d")
	const (
		iffTUN     = 0x0001
		iffNoPI    = 0x1000
		iffTUNExcl = 0x8000
	)
	binary.NativeEndian.PutUint16(request[16:], iffTUN|iffNoPI|iffTUNExcl)
	raw, err := device.SyscallConn()
	if err != nil {
		device.Close()
		return nil, "", err
	}
	var ioctlErr syscall.Errno
	err = raw.Control(func(fd uintptr) {
		_, _, ioctlErr = syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TUNSETIFF, uintptr(unsafe.Pointer(&request[0])))
	})
	if err != nil || ioctlErr != 0 {
		device.Close()
		if err == nil {
			err = ioctlErr
		}
		return nil, "", fmt.Errorf("create ICMP TUN interface: %w", err)
	}
	ifname, _, _ := bytes.Cut(request[:16], []byte{0})
	name := string(ifname)
	setup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for _, args := range [][]string{
		{"link", "set", "dev", name, "mtu", strconv.Itoa(settings.mtu)},
		{"-4", "address", "add", settings.inner.String(), "peer", settings.peer.String() + "/32", "dev", name},
		{"link", "set", "dev", name, "up"},
	} {
		if output, err := exec.CommandContext(setup, ip, args...).CombinedOutput(); err != nil {
			device.Close()
			return nil, "", fmt.Errorf("configure ICMP interface %s: %w: %s", name, err, bytes.TrimSpace(output))
		}
	}
	return device, name, nil
}
