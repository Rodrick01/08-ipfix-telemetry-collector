// Command ipfix-collector listens for IPFIX messages on UDP and exposes Prometheus
// counters about what it receives.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"ipfix-telemetry-collector/internal/ipfix"
	"ipfix-telemetry-collector/internal/metrics"
)

const (
	ipfixAddr   = ":4739" // the IANA port for IPFIX
	metricsAddr = ":2112"

	// maxDatagram is the largest UDP payload: a smaller buffer would cut long messages.
	maxDatagram = 65535

	// socketBuffer asks the kernel for room to absorb bursts.
	socketBuffer = 10 << 20

	// readTimeout lets the read loop notice that the context is done.
	readTimeout = time.Second
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	conn, err := listenUDP(ipfixAddr)
	if err != nil {
		logger.Error("opening the IPFIX socket failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	if err := conn.SetReadBuffer(socketBuffer); err != nil {
		logger.Warn("setting the socket buffer failed", slog.String("error", err.Error()))
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	metricsServer := &http.Server{Addr: metricsAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		logger.Info("serving metrics", slog.String("addr", metricsAddr))
		if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("the metrics server failed", slog.String("error", err.Error()))
			stop()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer conn.Close()
		logger.Info("listening for IPFIX", slog.String("addr", ipfixAddr))
		readLoop(ctx, logger, conn, ipfix.NewDecoder(logger))
	}()

	<-ctx.Done()
	logger.Info("shutting down")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := metricsServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("stopping the metrics server failed", slog.String("error", err.Error()))
	}

	wg.Wait()
	logger.Info("stopped")
}

func listenUDP(addr string) (*net.UDPConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	return net.ListenUDP("udp", udpAddr)
}

// readLoop reads datagrams until ctx is done and hands each one to the decoder.
func readLoop(ctx context.Context, logger *slog.Logger, conn *net.UDPConn, decoder *ipfix.Decoder) {
	buf := make([]byte, maxDatagram)

	for ctx.Err() == nil {
		if err := conn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
			logger.Error("setting the read deadline failed", slog.String("error", err.Error()))
			return
		}

		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			logger.Error("reading from the socket failed", slog.String("error", err.Error()))
			continue
		}

		metrics.PacketsReceived.Inc()
		if err := decoder.ParseUDP(buf[:n], remote); err != nil {
			logger.Debug("message rejected", slog.String("error", err.Error()), slog.String("from", remote.String()))
		}
	}
}
