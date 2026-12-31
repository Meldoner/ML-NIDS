package main

import "syscall"

func (q *spool) lockDirectory() error {
	return syscall.Flock(int(q.dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func (q *spool) lowDiskSpace() bool {
	var fs syscall.Statfs_t
	return syscall.Fstatfs(int(q.dir.Fd()), &fs) == nil && uint64(fs.Bavail)*uint64(fs.Bsize) < uint64(q.limit/5)
}
