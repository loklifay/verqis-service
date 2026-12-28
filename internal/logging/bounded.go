package logging

import (
	"bytes"
	"io"
	"os"
)

// ReadTail reads [path] whole when it fits in [limit] bytes, otherwise its newest
// whole lines within them: a file an older build left is never read whole.
func ReadTail(path string, limit int64) ([]byte, error) {
	return readWithin(path, 0, limit)
}

// ReadEnds reads [path] whole when it fits in twice [each] bytes, otherwise its
// first and its last whole lines within [each] bytes apiece.
func ReadEnds(path string, each int64) ([]byte, error) {
	return readWithin(path, each, each)
}

// readWithin reads [path] whole when it fits in [first] and [last] bytes together,
// otherwise the whole lines within the [first] of it and within the [last].
func readWithin(path string, first, last int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() <= first+last {
		return io.ReadAll(file)
	}
	kept := make([]byte, first+last)
	head, tail := kept[:first], kept[first:]
	if _, err := file.ReadAt(head, 0); err != nil {
		return nil, err
	}
	if _, err := file.ReadAt(tail, info.Size()-last); err != nil {
		return nil, err
	}
	return append(head[:bytes.LastIndexByte(head, '\n')+1], afterFirstLine(tail)...), nil
}

// afterFirstLine drops the line a cut went through, all of [cut] when it is one.
func afterFirstLine(cut []byte) []byte {
	end := bytes.IndexByte(cut, '\n')
	if end < 0 {
		return nil
	}
	return cut[end+1:]
}
