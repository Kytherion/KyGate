//go:build race

package load_test

// raceDetector: this test binary runs under -race, which slows code several
// times and adds memory, so the latency, memory, and throughput gates only log.
const raceDetector = true
