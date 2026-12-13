// Command ipfix-collector receives IPFIX over UDP, decodes the flow records and exposes
// Prometheus counters about them. It can also write every flow as a line of JSON.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Rodrick01/08-ipfix-telemetry-collector/internal/ipfix"
	"github.com/Rodrick01/08-ipfix-telemetry-collector/internal/metrics"
	"github.com/Rodrick01/08-ipfix-telemetry-collector/internal/sink"
)

const (
	// maxDatagram is the largest UDP payload: a smaller buffer would cut long messages.
	maxDatagram = 65535

	// socketBuffer asks the kernel for room to absorb bursts.
	socketBuffer = 10 << 20

	// readTimeout lets the read loop notice that the context is done.
	readTimeout = time.Second

	// sweepInterval is how often expired templates are dropped.
	sweepInterval = time.Minute
)

// config holds the command-line settings.
type config struct {
	listen           string
	metricsListen    string
	flows            string
	templateLifetime time.Duration
	debug            bool
}

func main() {
	var cfg config
	flag.StringVar(&cfg.listen, "listen", ":4739", "UDP address to receive IPFIX on")
	flag.StringVar(&cfg.metricsListen, "metrics", ":2112", "TCP address to serve /metrics on")
	flag.StringVar(&cfg.flows, "flows", "none", `where to write the flows as JSON lines: "none", "stdout" or a file`)
	flag.DurationVar(&cfg.templateLifetime, "template-lifetime", ipfix.DefaultTemplateLifetime,
		"how long a template or a sampling rate is kept without being refreshed")
	flag.BoolVar(&cfg.debug, "debug", false, "log every message received and why a message was rejected")
	flag.Parse()

	level := slog.LevelInfo
	if cfg.debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, logger, cfg, nil); err != nil {
		logger.Error("collector failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

// run serves until ctx is done. When ready is not nil it is called once both sockets are
// open, with the addresses they got.
func run(ctx context.Context, logger *slog.Logger, cfg config, ready func(ipfixAddr, metricsAddr net.Addr)) error {
	out, err := sink.Open(cfg.flows)
	if err != nil {
		return err
	}
	defer out.Close()

	udpAddr, err := net.ResolveUDPAddr("udp", cfg.listen)
	if err != nil {
		return fmt.Errorf("resolving %s: %w", cfg.listen, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("opening the IPFIX socket: %w", err)
	}
	defer conn.Close()
	if err := conn.SetReadBuffer(socketBuffer); err != nil {
		logger.Warn("setting the socket buffer failed", slog.String("error", err.Error()))
	}

	metricsListener, err := net.Listen("tcp", cfg.metricsListen)
	if err != nil {
		return fmt.Errorf("opening the metrics socket: %w", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	metricsServer := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	serveErr := make(chan error, 1)
	go func() { serveErr <- metricsServer.Serve(metricsListener) }()

	logger.Info("collector started",
		slog.String("ipfix", conn.LocalAddr().String()),
		slog.String("metrics", metricsListener.Addr().String()),
		slog.String("flows", cfg.flows),
	)
	if ready != nil {
		ready(conn.LocalAddr(), metricsListener.Addr())
	}

	decoder := ipfix.NewDecoder(cfg.templateLifetime)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		readLoop(ctx, logger, conn, decoder, out)
	}()

	select {
	case err := <-serveErr:
		return fmt.Errorf("the metrics server stopped: %w", err)
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := metricsServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("stopping the metrics server failed", slog.String("error", err.Error()))
	}
	<-loopDone
	return nil
}

// readLoop reads datagrams until ctx is done, decodes each one and passes its flows on.
func readLoop(ctx context.Context, logger *slog.Logger, conn *net.UDPConn, decoder *ipfix.Decoder, out sink.Sink) {
	buf := make([]byte, maxDatagram)
	nextSweep := time.Now().Add(sweepInterval)

	for ctx.Err() == nil {
		if now := time.Now(); now.After(nextSweep) {
			decoder.Sweep()
			metrics.TemplatesKnown.Set(float64(decoder.Templates()))
			nextSweep = now.Add(sweepInterval)
		}

		if err := conn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
			logger.Error("setting the read deadline failed", slog.String("error", err.Error()))
			return
		}
		n, remote, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			if ctx.Err() == nil {
				logger.Error("reading from the socket failed", slog.String("error", err.Error()))
			}
			continue
		}
		metrics.PacketsReceived.Inc()

		result, err := decoder.Decode(buf[:n], remote)
		if err != nil {
			metrics.ParseErrors.Inc()
		}
		if logger.Enabled(ctx, slog.LevelDebug) {
			logMessage(ctx, logger, remote, n, result, err)
		}
		metrics.Observe(remote.Addr(), result)
		if result.Templates > 0 {
			metrics.TemplatesKnown.Set(float64(decoder.Templates()))
		}

		if len(result.Flows) > 0 {
			if err := out.Write(result.Flows); err != nil {
				logger.Error("writing the flows failed", slog.String("error", err.Error()))
			}
		}
	}
}

// logMessage writes one debug line about a message: what it carried and, when the
// decoder rejected it, why.
func logMessage(ctx context.Context, logger *slog.Logger, remote netip.AddrPort, size int, result ipfix.Result, err error) {
	attrs := []slog.Attr{
		slog.String("from", remote.String()),
		slog.Int("bytes", size),
		slog.Uint64("observation_domain", uint64(result.ObservationDomain)),
		slog.Uint64("sequence", uint64(result.Sequence)),
		slog.Int("templates", result.Templates),
		slog.Int("flow_records", len(result.Flows)),
		slog.Int("options_records", result.OptionsRecords),
		slog.Int("data_sets_dropped", result.DroppedDataSets),
		slog.Uint64("records_lost", result.LostRecords),
		slog.Bool("sequence_reset", result.SequenceReset),
	}
	if err != nil {
		attrs = append(attrs, slog.String("error", err.Error()))
		logger.LogAttrs(ctx, slog.LevelDebug, "message rejected", attrs...)
		return
	}
	logger.LogAttrs(ctx, slog.LevelDebug, "message decoded", attrs...)
}
