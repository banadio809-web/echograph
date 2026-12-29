// Package worker runs persistent PHP engine processes. Each worker owns one
// php bin/analyze.php --worker subprocess and streams JSON jobs to it, so
// PHP startup and autoload cost is paid once per worker, not once per
// plugin. A hung or crashed engine is killed and restarted; one poison
// plugin cannot wedge the batch.
package worker

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"wp-audit/orchestrator/internal/model"
)

type Pool struct {
	PHPBin     string
	Engine     string
	Workers    int
	Timeout    time.Duration
	IncludeOOS bool
}

type process struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
}

type request struct {
	ID        int             `json:"id"`
	PluginDir string          `json:"plugin_dir"`
	Slug      string          `json:"slug"`
	Options   map[string]bool `json:"options"`
}

type response struct {
	ID     int                `json:"id"`
	OK     bool               `json:"ok"`
	Result model.EngineOutput `json:"result"`
	Error  string             `json:"error,omitempty"`
}

func (p *Pool) Run(jobs []model.Job) []model.Result {
	results := make([]model.Result, len(jobs))
	if len(jobs) == 0 {
		return results
	}
	workers := p.Workers
	if workers < 1 {
		workers = 1
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}
	jobCh := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var proc *process
			defer func() { kill(proc) }()
			for idx := range jobCh {
				var result model.Result
				result, proc = p.analyze(jobs[idx], proc)
				results[idx] = result
			}
		}()
	}
	for i := range jobs {
		jobCh <- i
	}
	close(jobCh)
	wg.Wait()
	return results
}

func (p *Pool) analyze(job model.Job, proc *process) (model.Result, *process) {
	result := model.Result{Job: job}
	for attempt := 0; attempt < 2; attempt++ {
		if proc == nil {
			started, err := p.start()
			if err != nil {
				result.Err = fmt.Sprintf("start engine: %v", err)
				return result, nil
			}
			proc = started
		}
		payload, err := json.Marshal(request{
			ID:        job.Index,
			PluginDir: job.Dir,
			Slug:      job.Slug,
			Options:   map[string]bool{"include_oos": p.IncludeOOS},
		})
		if err != nil {
			result.Err = err.Error()
			return result, proc
		}
		if _, err := proc.stdin.Write(append(payload, '\n')); err != nil {
			kill(proc)
			proc = nil
			continue
		}
		type readResult struct {
			line []byte
			err  error
		}
		ch := make(chan readResult, 1)
		go func(reader *bufio.Reader) {
			line, err := reader.ReadBytes('\n')
			ch <- readResult{line: line, err: err}
		}(proc.reader)
		timeout := p.Timeout
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		select {
		case <-time.After(timeout):
			kill(proc)
			result.Err = fmt.Sprintf("engine timeout after %s", timeout)
			return result, nil
		case read := <-ch:
			if read.err != nil && len(read.line) == 0 {
				kill(proc)
				proc = nil
				continue
			}
			var resp response
			if err := json.Unmarshal(read.line, &resp); err != nil {
				kill(proc)
				result.Err = fmt.Sprintf("decode engine response: %v", err)
				return result, nil
			}
			if !resp.OK {
				result.Err = resp.Error
				return result, proc
			}
			result.Output = resp.Result
			return result, proc
		}
	}
	result.Err = "engine process failed after retry"
	return result, proc
}

func (p *Pool) start() (*process, error) {
	phpBin := p.PHPBin
	if phpBin == "" {
		phpBin = "php"
	}
	cmd := exec.Command(phpBin, "-d", "memory_limit=512M", p.Engine, "--worker")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &process{cmd: cmd, stdin: stdin, reader: bufio.NewReaderSize(stdout, 1<<20)}, nil
}

func kill(proc *process) {
	if proc == nil {
		return
	}
	_ = proc.stdin.Close()
	if proc.cmd.Process != nil {
		_ = proc.cmd.Process.Kill()
	}
	_ = proc.cmd.Wait()
}
