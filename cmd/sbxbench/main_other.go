//go:build !windows

package main

import (
	"fmt"
	"os"

	"github.com/moruoruo/sbxbench/internal/model"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "compare":
			cmdCompare(os.Args[2:])
			return
		case "version", "-v", "--version":
			fmt.Println("sbxbench", model.Version)
			return
		case "help", "-h", "--help":
			fmt.Println("Usage: sbxbench compare [--format md|html] [-o file] report.json ...\nRunning benchmarks requires Windows.")
			return
		}
	}
	fmt.Fprintln(os.Stderr, "Running benchmarks requires Windows. Use sbxbench compare to view saved reports.")
	os.Exit(1)
}
