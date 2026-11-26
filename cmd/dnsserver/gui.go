/** @file
 * @brief Локальная веб-панель и её HTTP API.
 */
package main

import (
	"context"
	"embed" // файлы панели входят в бинарник
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

//go:embed web/*
var dashboardFiles embed.FS

/**
 * @brief Открывает веб-панель на свободном порту loopback.
 * @param[in] ctx Контекст, управляющий HTTP-сервером.
 * @param[in] cancel Остановка службы при сбое панели.
 * @return Ошибка открытия порта или nil после запуска.
 */
func (s *server) serveGUI(ctx context.Context, cancel context.CancelFunc) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	host := listener.Addr().String()
	web := &http.Server{
		Handler:        s.guiHandler(host),
		ReadTimeout:    5 * time.Second,
		WriteTimeout:   10 * time.Second,
		IdleTimeout:    30 * time.Second,
		MaxHeaderBytes: 8192,
	}
	fmt.Printf("Панель DNS: http://%s/\n", host)
	go func() {
		stop := context.AfterFunc(ctx, func() { web.Close() })
		defer stop()
		if err := web.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, err)
			cancel()
		}
	}()
	return nil
}

/**
 * @brief Связывает файлы панели и команды API с локальным HTTP-сервером.
 * @param[in] host Адрес панели с портом для проверки Host и Origin.
 * @return Обработчик HTTP-запросов.
 */
func (s *server) guiHandler(host string) http.Handler {
	mux := http.NewServeMux()
	files, _ := fs.Sub(dashboardFiles, "web")
	mux.Handle("GET /", http.FileServerFS(files))
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		stats := s.backend.Stats()
		s.mu.Lock()
		recent := append([]historyEntry{}, s.recent...)
		denied, limited := s.denied, s.limited
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"address": s.tcp.Addr().String(), "stats": stats, "recent": recent,
			"denied": denied, "limited": limited,
		})
	})
	slots := make(chan struct{}, 4)
	mux.HandleFunc("POST /api/query", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256))
		name := strings.TrimSpace(string(data))
		if err != nil || name == "" {
			http.Error(w, "Введите DNS-имя длиной до 253 символов.", http.StatusBadRequest)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "Панель занята. Повторите запрос.", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, queryPanel(s.tcp.Addr().(*net.TCPAddr), name))
	})
	mux.HandleFunc("POST /api/clear", func(w http.ResponseWriter, r *http.Request) {
		s.backend.Clear()
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if r.Host != host || (r.Method == http.MethodPost && r.Header.Get("Origin") != "http://"+host) {
			http.Error(w, "Доступ запрещён", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
