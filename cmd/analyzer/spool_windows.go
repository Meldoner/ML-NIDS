package main

import "errors"

// Offline feature export does not open a queue. Never run one without a lock.
func (*spool) lockDirectory() error { return errors.New("the result queue requires Linux") }
func (*spool) lowDiskSpace() bool   { return true }
