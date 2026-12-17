//go:build amd64

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
)

const (
	exitMatch = 0
	exitNone  = 1
	exitErr   = 2

	progName        = "go_md5"
	cpuBatchStrings = 8192
	cpuBatchBytes   = 1 << 20
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(progName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("f", "", "read input strings from a file, one per line")
	fs.StringVar(file, "file", "", "read input strings from a file, one per line")
	device := fs.String("device", "auto", "auto, cpu, gpu, or a GPU index")
	jobs := fs.Int("jobs", 0, "CPU workers (default: GOMAXPROCS)")
	list := fs.Bool("list-devices", false, "list OpenCL GPUs and exit")
	openclLib := fs.String("opencl-lib", "", "path to libOpenCL.so.1 or OpenCL.dll")
	skipEmpty := fs.Bool("skip-empty", false, "skip empty lines in file and stdin input")
	rulesPath := fs.String("r", "", "apply a hashcat rule file to each input string")
	fs.StringVar(rulesPath, "rules", "", "apply a hashcat rule file to each input string")
	quiet := fs.Bool("q", false, "do not print the GPU fallback notice")
	fs.BoolVar(quiet, "quiet", false, "do not print the GPU fallback notice")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: %s [flags] <index-file> [string...]\n\n", progName)
		fmt.Fprintf(fs.Output(), "Hash each input string with MD5 and compare it to the full hash in index-file.\n")
		fmt.Fprintf(fs.Output(), "With -r, each string is mutated by every rule before it is hashed. A match prints the mutated string.\n")
		fmt.Fprintf(fs.Output(), "On a match, print the string to stdout and exit 0. File input prints progress to stderr.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitMatch
		}
		return exitErr
	}
	if err := checkPlatform(); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", progName, err)
		return exitErr
	}
	choice, err := parseDevice(*device)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", progName, err)
		return exitErr
	}
	if *jobs < 0 {
		fmt.Fprintf(stderr, "%s: -jobs must be >= 0\n", progName)
		return exitErr
	}
	workerCount := *jobs
	if workerCount == 0 {
		workerCount = runtime.GOMAXPROCS(0)
	}

	if *list {
		return listDevices(*openclLib, stdout, stderr)
	}
	rest := fs.Args()
	if len(rest) < 1 {
		fmt.Fprintf(stderr, "%s: index file required\n", progName)
		fs.Usage()
		return exitErr
	}
	indexPath := rest[0]
	positionals := rest[1:]
	if *file != "" && len(positionals) > 0 {
		fmt.Fprintf(stderr, "%s: pass strings with -f or as arguments, not both\n", progName)
		return exitErr
	}
	ref, err := parseIndex(indexPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", progName, err)
		return exitErr
	}
	var rules []rule
	if *rulesPath != "" {
		rules, err = loadRules(*rulesPath)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", progName, err)
			return exitErr
		}
	}

	var (
		src      *lineReader
		fileData []byte
		ranges   [][2]int
		total    uint64
		fileMode bool
	)
	switch {
	case *file != "":
		f, err := os.Open(*file)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", progName, err)
			return exitErr
		}
		defer f.Close()
		data, release, err := mapFile(f)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", progName, err)
			return exitErr
		}
		defer release()
		fileData = data
		ranges = splitRanges(data, workerCount)
		total = countMapped(data, ranges, *skipEmpty)
		if len(rules) > 0 {
			total *= uint64(len(rules))
		}
		fileMode = true
	case len(positionals) > 0:
		src = newSliceReader(positionals)
	default:
		src = newLineReader(os.Stdin, *skipEmpty)
	}

	gpu, gpuErr := selectGPU(choice, *openclLib)
	if gpuErr != nil && choice.mode != "auto" && choice.mode != "cpu" {
		fmt.Fprintf(stderr, "%s: %v\n", progName, gpuErr)
		return exitErr
	}
	if gpuErr != nil && choice.mode == "auto" && !*quiet {
		fmt.Fprintf(stderr, "%s: OpenCL GPU unavailable (%v); using CPU\n", progName, gpuErr)
	}
	if gpu != nil {
		defer gpu.Close()
	}

	var prog *progress
	if fileMode {
		prog = startProgress(total, stderr)
	}
	maxStrs, maxBytes := cpuBatchStrings, cpuBatchBytes
	if gpu != nil {
		maxStrs, maxBytes = gpu.maxStrs, gpu.maxBytes
		if len(rules) > 0 {
			maxStrs = rulesBatchStrs(len(rules), gpu.maxStrs, !gpu.info.unified)
		}
	}
	var (
		match string
		found bool
		sErr  error
	)
	switch {
	case len(rules) > 0:
		var next func() (batch, error)
		if fileMode {
			cur := &mapCursor{data: fileData, skip: *skipEmpty}
			next = func() (batch, error) {
				return cur.nextBatch(maxStrs, maxBytes)
			}
		} else {
			next = func() (batch, error) {
				return readBatch(src, maxStrs, maxBytes)
			}
		}
		if gpu != nil {
			match, found, sErr = gpu.searchRules(next, rules, ref, prog)
		} else {
			match, found, sErr = searchRules(next, rules, ref, workerCount, prog)
		}
	case gpu == nil && fileMode:
		match, found = searchMapped(fileData, ranges, *skipEmpty, ref, prog)
	case gpu != nil && fileMode:
		cur := &mapCursor{data: fileData, skip: *skipEmpty}
		next := func() (batch, error) {
			return cur.nextBatch(maxStrs, maxBytes)
		}
		match, found, sErr = gpu.search(next, ref, prog)
	default:
		next := func() (batch, error) {
			return readBatch(src, maxStrs, maxBytes)
		}
		if gpu != nil {
			match, found, sErr = gpu.search(next, ref, prog)
		} else {
			match, found, sErr = searchCPU(next, ref, workerCount, prog)
		}
	}
	if prog != nil {
		prog.stopAndWait()
	}
	if sErr != nil {
		fmt.Fprintf(stderr, "%s: %v\n", progName, sErr)
		return exitErr
	}
	if !found {
		return exitNone
	}
	if _, err := io.WriteString(stdout, match); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", progName, err)
		return exitErr
	}
	if _, err := io.WriteString(stdout, "\n"); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", progName, err)
		return exitErr
	}
	return exitMatch
}

type deviceChoice struct {
	mode  string
	index int
}

func parseDevice(s string) (deviceChoice, error) {
	switch s {
	case "auto", "cpu", "gpu":
		return deviceChoice{mode: s}, nil
	default:
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return deviceChoice{}, fmt.Errorf("invalid -device %q", s)
		}
		return deviceChoice{mode: "index", index: n}, nil
	}
}

func selectGPU(choice deviceChoice, lib string) (*gpuDevice, error) {
	if choice.mode == "cpu" {
		return nil, nil
	}
	index := 0
	if choice.mode == "index" {
		index = choice.index
	}
	return openGPU(lib, index)
}

func listDevices(lib string, stdout, stderr io.Writer) int {
	devs, err := listGPUs(lib)
	if err != nil {
		if lib != "" {
			fmt.Fprintf(stderr, "%s: %v\n", progName, err)
			return exitErr
		}
		fmt.Fprintln(stdout, "no OpenCL GPU devices")
		return exitMatch
	}
	if len(devs) == 0 {
		fmt.Fprintln(stdout, "no OpenCL GPU devices")
		return exitMatch
	}
	for i, d := range devs {
		kind := "discrete"
		if d.unified {
			kind = "unified"
		}
		fmt.Fprintf(stdout, "%d\t%s\t%s\t%s\t%dCU\t%.1fGiB\n", i, d.name, d.vendor, kind, d.computeUnits, float64(d.globalMem)/(1<<30))
	}
	return exitMatch
}

func newSliceReader(strs []string) *lineReader {
	return &lineReader{slice: strs}
}
