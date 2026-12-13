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
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"ipfix-telemetry-collector/internal/ipfix"
	"ipfix-telemetry-collector/internal/metrics"
	"ipfix-telemetry-collector/internal/sink"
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
}

func main() {
	var cfg config
	flag.StringVar(&cfg.listen, "listen", ":4739", "UDP address to receive IPFIX on")
	flag.StringVar(&cfg.metricsListen, "metrics", ":2112", "TCP address to serve /metrics on")
	flag.StringVar(&cfg.flows, "flows", "none", `where to write the flows as JSON lines: "none", "stdout" or a file`)
	flag.DurationVar(&cfg.templateLifetime, "template-lifetime", ipfix.DefaultTemplateLifetime,
		"how long a template is kept without being refreshed")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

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
			logger.Debug("message rejected", slog.String("error", err.Error()), slog.String("from", remote.String()))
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
