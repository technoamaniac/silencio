package controllers

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/services/bypasses"
)

// everyDevice is what a request names in place of an address for the bypass for every device.
const everyDevice = "all"

// bypassInfo is a bypass as the API sends it.
type bypassInfo struct {
	Kind   models.BypassKind `json:"kind"`             // "every_device" or "device".
	Device string            `json:"device,omitempty"` // The device's address, for kind "device".
	EndsAt *time.Time        `json:"endsAt"`           // Null if it lasts until the admin ends it.
}

// Bypasses is the controller for having one device, or every device, bypass silencio.
type Bypasses struct {
	service bypasses.Service
	log     *slog.Logger
}

// NewBypasses returns the Bypasses controller for service.
func NewBypasses(service bypasses.Service, log *slog.Logger) *Bypasses {
	return &Bypasses{service: service, log: log}
}

// Register adds the endpoints to mux, where a device is an address or "all"; the service refuses anyone but the admin.
func (c *Bypasses) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/bypasses", c.list)
	mux.HandleFunc("POST /api/bypasses", c.setBypass)
	mux.HandleFunc("DELETE /api/bypasses/{device}", c.endBypass)
}

// list lists the bypasses in effect, the one for every device first.
func (c *Bypasses) list(w http.ResponseWriter, req *http.Request) {
	list, err := c.service.GetBypasses(req.Context())
	if err != nil {
		fail(w, req, c.log, err, "could not list the bypasses")

		return
	}

	infos := make([]bypassInfo, 0, len(list))
	for _, bypass := range list {
		infos = append(infos, infoOf(bypass))
	}

	writeJSON(w, infos)
}

// setBypass has the body's device bypass silencio for its seconds, or until the admin ends it if they are 0, and sends the bypass back.
func (c *Bypasses) setBypass(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Device  string `json:"device"`
		Seconds int64  `json:"seconds"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, limits.APIRequestBody)).Decode(&body); err != nil {
		http.Error(w, `send {"device": ..., "seconds": ...}, with 0 seconds to bypass until you end it`, http.StatusBadRequest)

		return
	}

	ip, err := parseDevice(body.Device)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	bypass, err := c.service.SetBypass(req.Context(), ip, time.Duration(body.Seconds)*time.Second)
	if err != nil {
		fail(w, req, c.log, err, "could not start the bypass")

		return
	}

	writeJSONStatus(w, http.StatusCreated, infoOf(bypass))
}

// endBypass ends the device's bypass.
func (c *Bypasses) endBypass(w http.ResponseWriter, req *http.Request) {
	ip, err := parseDevice(req.PathValue("device"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	if err := c.service.EndBypass(req.Context(), ip); err != nil {
		fail(w, req, c.log, err, "could not end the bypass")

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// parseDevice returns the address device names, or the zero Addr for "all".
func parseDevice(device string) (netip.Addr, error) {
	if device == everyDevice {
		return netip.Addr{}, nil
	}

	ip, err := netip.ParseAddr(device)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("a device is an IP address or %q", everyDevice)
	}

	return ip, nil
}

// infoOf returns bypass as the API sends it.
func infoOf(bypass *models.Bypass) bypassInfo {
	info := bypassInfo{Kind: bypass.Kind, EndsAt: bypass.EndsAt}
	if bypass.DeviceIP.IsValid() {
		info.Device = bypass.DeviceIP.String()
	}

	return info
}
