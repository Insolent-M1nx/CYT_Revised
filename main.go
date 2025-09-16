package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type Sighting struct {
	TS      time.Time `json:"ts"`
	MAC     string    `json:"mac"`
	SSID    string    `json:"ssid,omitempty"`
	RSSI    int8      `json:"rssi,omitempty"`
	Channel int       `json:"channel,omitempty"`
	Source  string    `json:"src"`
}

type WindowCounter struct {
	sync.Mutex
	// map[mac] -> list of timestamps (or count per bucket)
	events map[string][]time.Time
	// sliding durations
	short time.Duration
	med   time.Duration
	long  time.Duration
}

func NewWindowCounter(short, med, long time.Duration) *WindowCounter {
	return &WindowCounter{
		events: make(map[string][]time.Time),
		short:  short,
		med:    med,
		long:   long,
	}
}

// Add a sighting
func (w *WindowCounter) Add(mac string, t time.Time) {
	w.Lock()
	defer w.Unlock()
	mac = strings.ToLower(mac)
	w.events[mac] = append(w.events[mac], t)
}

// Compute whether a mac is persistent
func (w *WindowCounter) IsPersistent(mac string, shortThresh, medThresh, longThresh int) bool {
	w.Lock()
	defer w.Unlock()
	now := time.Now()
	list := w.events[mac]
	keep := make([]time.Time, 0, len(list))
	shortCnt, medCnt, longCnt := 0, 0, 0
	for _, ts := range list {
		age := now.Sub(ts)
		if age <= w.long {
			keep = append(keep, ts)
			if age <= w.short {
				shortCnt++
			}
			if age <= w.med {
				medCnt++
			}
			if age <= w.long {
				longCnt++
			}
		}
	}
	// prune
	w.events[mac] = keep
	// simple scoring
	if shortCnt >= shortThresh || medCnt >= medThresh || longCnt >= longThresh {
		return true
	}
	return false
}

func main() {
	iface := flag.String("iface", "", "monitor mode interface (required) or leave empty to use pcap")
	pcapFile := flag.String("pcap", "", "pcap file to read (optional)")
	dbPath := flag.String("db", "cytng.db", "sqlite db path")
	outLog := flag.String("log", "events.jsonl", "jsonl output")
	shortWindow := flag.Duration("window-short", 5*time.Minute, "short sliding window")
	medWindow := flag.Duration("window-med", 30*time.Minute, "medium sliding window")
	longWindow := flag.Duration("window-long", 240*time.Minute, "long sliding window")
	flag.Parse()

	if *iface == "" && *pcapFile == "" {
		log.Fatalf("either --iface or --pcap must be provided")
	}

	// open sqlite
	db, err := sql.Open("sqlite3", *dbPath)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()
	_, _ = db.Exec(`CREATE TABLE IF NOT EXISTS sightings (
		id INTEGER PRIMARY KEY,
		mac TEXT,
		ssid TEXT,
		rssi INTEGER,
		channel INTEGER,
		ts DATETIME
	);`)
	// open jsonl
	fout, err := os.OpenFile(*outLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatalf("open log: %v", err)
	}
	defer fout.Close()
	enc := json.NewEncoder(fout)

	// prepare capture handle
	var handle *pcap.Handle
	if *pcapFile != "" {
		handle, err = pcap.OpenOffline(*pcapFile)
		if err != nil {
			log.Fatalf("pcap open offline: %v", err)
		}
	} else {
		handle, err = pcap.OpenLive(*iface, 65536, true, pcap.BlockForever)
		if err != nil {
			log.Fatalf("open live: %v", err)
		}
		// set radio header type to Radiotap (typical)
		err = handle.SetLinkType(layers.LinkTypeIEEE802_11Radiotap)
		if err != nil {
			log.Printf("warning: unable to set link type to radiotap: %v", err)
		}
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	windows := NewWindowCounter(*shortWindow, *medWindow, *longWindow)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// signal handling
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt)
	go func() {
		<-sigc
		log.Println("interrupt, stopping")
		cancel()
	}()

	// thresholds for persistence (tune these in config)
	shortThresh, medThresh, longThresh := 3, 5, 8

	log.Println("starting capture...")
	for {
		select {
		case <-ctx.Done():
			return
		case pkt, ok := <-packetSource.Packets():
			if !ok {
				// EOF (pcap file)
				return
			}
			// radiotap / dot11 decode
			dot11Layer := pkt.Layer(layers.LayerTypeDot11)
			if dot11Layer == nil {
				// not IEEE802.11
				continue
			}
			dot11, _ := dot11Layer.(*layers.Dot11)
			if dot11 == nil {
				continue
			}
			// only management frames
			if dot11.Type != layers.Dot11TypeMgmt {
				continue
			}
			// check subtype for probe request
			if dot11.Subtype != layers.Dot11MgmtSubtypeProbeReq {
				continue
			}
			srcMAC := dot11.Address2.String()
			// try to get SSID IE
			ssid := ""
			if mgmt := pkt.Layer(layers.LayerTypeDot11MgmtProbeReq); mgmt != nil {
				if probeReq, ok := mgmt.(*layers.Dot11MgmtProbeReq); ok {
					for _, ie := range probeReq.InformationElements {
						if ie.ID == layers.Dot11InformationElementIDSSID {
							ssid = strings.TrimSpace(string(ie.Info))
						}
					}
				}
			}
			// RSSI can come from Radiotap if present
			rssi := int8(0)
			if rt := pkt.Layer(layers.LayerTypeRadioTap); rt != nil {
				if r, ok := rt.(*layers.RadioTap); ok {
					// radio tap may have DBMAntennaSignal
					rssi = int8(r.DBMAntennaSignal)
				}
			}
			s := Sighting{
				TS:     pkt.Metadata().Timestamp.UTC(),
				MAC:    strings.ToLower(srcMAC),
				SSID:   ssid,
				RSSI:   rssi,
				Source: "probe_req",
			}
			// log JSON
			if err := enc.Encode(s); err != nil {
				log.Printf("encode err: %v", err)
			}
			// write to sqlite
			_, _ = db.Exec(`INSERT INTO sightings (mac, ssid, rssi, channel, ts) VALUES (?, ?, ?, ?, ?)`,
				s.MAC, s.SSID, s.RSSI, 0, s.TS)

			// windows
			windows.Add(s.MAC, s.TS)
			if windows.IsPersistent(s.MAC, shortThresh, medThresh, longThresh) {
				// Emit an event (simple log for now)
				log.Printf("[EVENT] persistent device detected mac=%s ssid=%s ts=%s\n", s.MAC, s.SSID, s.TS.Format(time.RFC3339))
			}
		}
	}
}
