package controllers

import (
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/technoamaniac/silencio/internal/services"
	"github.com/technoamaniac/silencio/internal/services/metrics"
)

// Devices is the controller for the devices silencio has seen.
type Devices struct {
	services *services.Catalog
	log      *slog.Logger
}

// NewDevices returns the Devices controller, which lists devices with what was done for each today.
func NewDevices(catalog *services.Catalog, log *slog.Logger) *Devices {
	return &Devices{services: catalog, log: log}
}

// Register adds the endpoints to mux; the service refuses anyone but the admin.
func (c *Devices) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/devices", c.list)
	mux.HandleFunc("DELETE /api/devices/{ip}", c.delete)
}

// list lists the devices seen, with what was done for each today.
func (c *Devices) list(w http.ResponseWriter, req *http.Request) {
	type today struct {
		Blocked   int64 `json:"blocked"`
		Rewritten int64 `json:"rewritten"`
	}
	type device struct {
		IP       string     `json:"ip"`
		Hostname string     `json:"hostname"`
		LastSeen *time.Time `json:"lastSeen"`
		Today    today      `json:"today"`
	}

	seen, err := c.services.Devices.GetDevices(req.Context())
	if err != nil {
		fail(w, req, c.log, err, "could not list the devices")

		return
	}

	location, err := locationFrom(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	done, err := c.services.Metrics.GetDeviceActivity(req.Context(), &metrics.DeviceActivityInput{Location: location})
	if err != nil {
		fail(w, req, c.log, err, "could not list the devices")

		return
	}

	todays := map[netip.Addr]*metrics.DeviceActivity{}
	for _, a := range done {
		todays[a.IP] = a
	}

	list := []device{}
	for _, d := range seen {
		a := todays[d.IP]
		if a == nil {
			a = &metrics.DeviceActivity{}
		}

		list = append(list, device{IP: d.IP.String(), Hostname: d.Hostname, LastSeen: d.LastSeen, Today: today{a.Blocked, a.Rewritten}})
	}

	writeJSON(w, list)
}

// delete forgets a device until it is seen again.
func (c *Devices) delete(w http.ResponseWriter, req *http.Request) {
	ip, err := netip.ParseAddr(req.PathValue("ip"))
	if err != nil {
		http.Error(w, "an IP address in the path is required", http.StatusBadRequest)

		return
	}

	if err := c.services.Devices.Delete(req.Context(), ip); err != nil {
		fail(w, req, c.log, err, "could not forget the device")

		return
	}

	w.WriteHeader(http.StatusNoContent)
}
