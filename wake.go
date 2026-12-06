package main

import (
	"context"
	"net"
	"time"
)

func sendMagicPacket(mac net.HardwareAddr, broadcast net.IP) error {
	lc := net.ListenConfig{Control: enableBroadcast}
	conn, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		return err
	}
	defer conn.Close()
	dest := &net.UDPAddr{IP: broadcast, Port: 9}
	for i := 0; i < 3; i++ {
		if _, err := conn.WriteTo(packet(mac), dest); err != nil {
			return err
		}
		if i < 2 {
			time.Sleep(250 * time.Millisecond)
		}
	}
	return nil
}
