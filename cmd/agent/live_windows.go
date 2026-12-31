package main

import (
	"context"
	"errors"
)

func live(context.Context, string, *stream) error {
	return errors.New("live capture requires Linux; use -pcap on Windows")
}
