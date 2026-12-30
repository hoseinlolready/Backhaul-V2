package icmp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

func init() {
	openDevice = openTUN
}

func openTUN(ctx context.Context, settings Settings) (io.ReadWriteCloser, string, error) {
	ip, err := exec.LookPath("ip")
	if err != nil {
		return nil, "", fmt.Errorf("icmp transport requires iproute2: %w", err)
	}
	const tunPath = "/dev/net/tun"
	fd, err := unix.Open(tunPath, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open /dev/net/tun: %w", err)
	}
	tunReady := false
	defer func() {
		if !tunReady {
			unix.Close(fd)
		}
	}()
	request, err := unix.NewIfreq("bhicmp%d")
	if err != nil {
		return nil, "", err
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		return nil, "", fmt.Errorf("create ICMP TUN interface: %w", err)
	}
	name := request.Name()
	setup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for _, args := range [][]string{
		{"link", "set", "dev", name, "mtu", strconv.Itoa(settings.mtu)},
		{"-4", "address", "add", settings.inner.String(), "peer", settings.peer.String() + "/32", "dev", name},
		{"link", "set", "dev", name, "up"},
	} {
		if output, err := exec.CommandContext(setup, ip, args...).CombinedOutput(); err != nil {
			return nil, "", fmt.Errorf("configure ICMP interface %s: %w: %s", name, err, bytes.TrimSpace(output))
		}
	}
	tunReady = true
	return os.NewFile(uintptr(fd), tunPath), name, nil
}
