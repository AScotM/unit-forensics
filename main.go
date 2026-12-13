package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"
)

type Options struct {
	Sensitive       bool
	Command         string
	Unit            string
	Pattern         string
	Format          string
	Output          string
	Snapshot        string
	Baseline        string
	Since           string
	Scope           string
	Limit           int
	JournalLines    int
	Workers         int
	Timeout         time.Duration
	IncludeInactive bool
	IncludeUser     bool
	Deep            bool
	Strict          bool
}

type Unit struct {
	Name                string            `json:"name"`
	Description         string            `json:"description,omitempty"`
	Load                string            `json:"load_state,omitempty"`
	Active              string            `json:"active_state,omitempty"`
	Sub                 string            `json:"sub_state,omitempty"`
	FileState           string            `json:"file_state,omitempty"`
	Properties          map[string]string `json:"properties,omitempty"`
	Dependencies        []string          `json:"dependencies,omitempty"`
	ReverseDependencies []string          `json:"reverse_dependencies,omitempty"`
	Journal             []JournalEntry    `json:"journal,omitempty"`
	Configuration       []ConfigFile      `json:"configuration,omitempty"`
	Processes           []Process         `json:"processes,omitempty"`
	Findings            []Finding         `json:"findings,omitempty"`
	Score               int               `json:"risk_score"`
	Severity            string            `json:"severity"`
	Errors              []string          `json:"errors,omitempty"`
}

type JournalEntry struct {
	Timestamp  string `json:"timestamp"`
	Priority   int    `json:"priority"`
	Message    string `json:"message"`
	PID        string `json:"pid,omitempty"`
	Identifier string `json:"identifier,omitempty"`
}

type ConfigFile struct {
	Owner    string `json:"owner,omitempty"`
	Path     string `json:"path"`
	SHA256   string `json:"sha256,omitempty"`
	Mode     string `json:"mode,omitempty"`
	Size     int64  `json:"size,omitempty"`
	Modified string `json:"modified,omitempty"`
	Error    string `json:"error,omitempty"`
}

type Process struct {
	PID      int    `json:"pid"`
	PPID     int    `json:"ppid"`
	Name     string `json:"name"`
	State    string `json:"state"`
	RSSBytes uint64 `json:"rss_bytes"`
	Threads  int    `json:"threads"`
	Command  string `json:"command,omitempty"`
}

type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Weight   int    `json:"weight"`
}

type Report struct {
	Version   string   `json:"version"`
	Host      string   `json:"host"`
	Generated string   `json:"generated"`
	Command   string   `json:"command"`
	Scope     string   `json:"scope"`
	Units     []Unit   `json:"units"`
	Summary   Summary  `json:"summary"`
	Errors    []string `json:"errors,omitempty"`
}

type Summary struct {
	Incomplete int `json:"incomplete"`
	Total      int `json:"total"`
	Active     int `json:"active"`
	Inactive   int `json:"inactive"`
	Failed     int `json:"failed"`
	HighRisk   int `json:"high_risk"`
	MediumRisk int `json:"medium_risk"`
	Findings   int `json:"findings"`
}

type Change struct {
	Unit   string `json:"unit"`
	Kind   string `json:"kind"`
	Field  string `json:"field,omitempty"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

type DiffReport struct {
	Generated string   `json:"generated"`
	Before    string   `json:"before"`
	After     string   `json:"after"`
	Changes   []Change `json:"changes"`
}

type PropertySpec struct {
	Name        string
	Category    string
	Kind        string
	Importance  int
	Description string
}

var propertySpecs = []PropertySpec{
	{
		Name:        "Id",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property Id",
	},
	{
		Name:        "Names",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property Names",
	},
	{
		Name:        "Description",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property Description",
	},
	{
		Name:        "LoadState",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property LoadState",
	},
	{
		Name:        "ActiveState",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property ActiveState",
	},
	{
		Name:        "SubState",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property SubState",
	},
	{
		Name:        "UnitFileState",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property UnitFileState",
	},
	{
		Name:        "FragmentPath",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property FragmentPath",
	},
	{
		Name:        "SourcePath",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property SourcePath",
	},
	{
		Name:        "DropInPaths",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property DropInPaths",
	},
	{
		Name:        "Documentation",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property Documentation",
	},
	{
		Name:        "Requires",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property Requires",
	},
	{
		Name:        "Wants",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property Wants",
	},
	{
		Name:        "Requisite",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property Requisite",
	},
	{
		Name:        "BindsTo",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property BindsTo",
	},
	{
		Name:        "PartOf",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property PartOf",
	},
	{
		Name:        "Upholds",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property Upholds",
	},
	{
		Name:        "Conflicts",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property Conflicts",
	},
	{
		Name:        "Before",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property Before",
	},
	{
		Name:        "After",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property After",
	},
	{
		Name:        "OnFailure",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property OnFailure",
	},
	{
		Name:        "OnSuccess",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property OnSuccess",
	},
	{
		Name:        "Triggers",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property Triggers",
	},
	{
		Name:        "TriggeredBy",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property TriggeredBy",
	},
	{
		Name:        "PropagatesReloadTo",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property PropagatesReloadTo",
	},
	{
		Name:        "ReloadPropagatedFrom",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property ReloadPropagatedFrom",
	},
	{
		Name:        "JoinsNamespaceOf",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property JoinsNamespaceOf",
	},
	{
		Name:        "RequiresMountsFor",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property RequiresMountsFor",
	},
	{
		Name:        "ConditionResult",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property ConditionResult",
	},
	{
		Name:        "AssertResult",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property AssertResult",
	},
	{
		Name:        "Transient",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property Transient",
	},
	{
		Name:        "Perpetual",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property Perpetual",
	},
	{
		Name:        "StopWhenUnneeded",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property StopWhenUnneeded",
	},
	{
		Name:        "RefuseManualStart",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property RefuseManualStart",
	},
	{
		Name:        "RefuseManualStop",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property RefuseManualStop",
	},
	{
		Name:        "AllowIsolate",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property AllowIsolate",
	},
	{
		Name:        "DefaultDependencies",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property DefaultDependencies",
	},
	{
		Name:        "CollectMode",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property CollectMode",
	},
	{
		Name:        "JobTimeoutUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  4,
		Description: "systemd property JobTimeoutUSec",
	},
	{
		Name:        "JobRunningTimeoutUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  5,
		Description: "systemd property JobRunningTimeoutUSec",
	},
	{
		Name:        "StartLimitIntervalUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  1,
		Description: "systemd property StartLimitIntervalUSec",
	},
	{
		Name:        "StartLimitBurst",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property StartLimitBurst",
	},
	{
		Name:        "FailureAction",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property FailureAction",
	},
	{
		Name:        "SuccessAction",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property SuccessAction",
	},
	{
		Name:        "StartLimitAction",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property StartLimitAction",
	},
	{
		Name:        "JobTimeoutAction",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property JobTimeoutAction",
	},
	{
		Name:        "OnFailureJobMode",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property OnFailureJobMode",
	},
	{
		Name:        "OnSuccessJobMode",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property OnSuccessJobMode",
	},
	{
		Name:        "IgnoreOnIsolate",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property IgnoreOnIsolate",
	},
	{
		Name:        "IgnoreOnSnapshot",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property IgnoreOnSnapshot",
	},
	{
		Name:        "NeedDaemonReload",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property NeedDaemonReload",
	},
	{
		Name:        "InvocationID",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property InvocationID",
	},
	{
		Name:        "StateChangeTimestamp",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property StateChangeTimestamp",
	},
	{
		Name:        "ActiveEnterTimestamp",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property ActiveEnterTimestamp",
	},
	{
		Name:        "ActiveExitTimestamp",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property ActiveExitTimestamp",
	},
	{
		Name:        "InactiveEnterTimestamp",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property InactiveEnterTimestamp",
	},
	{
		Name:        "InactiveExitTimestamp",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property InactiveExitTimestamp",
	},
	{
		Name:        "CanStart",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property CanStart",
	},
	{
		Name:        "CanStop",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property CanStop",
	},
	{
		Name:        "CanReload",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property CanReload",
	},
	{
		Name:        "CanIsolate",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property CanIsolate",
	},
	{
		Name:        "CanFreeze",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property CanFreeze",
	},
	{
		Name:        "FreezerState",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property FreezerState",
	},
	{
		Name:        "ControlGroup",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property ControlGroup",
	},
	{
		Name:        "ControlPID",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property ControlPID",
	},
	{
		Name:        "MainPID",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property MainPID",
	},
	{
		Name:        "ExecMainPID",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property ExecMainPID",
	},
	{
		Name:        "ExecMainCode",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property ExecMainCode",
	},
	{
		Name:        "ExecMainStatus",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property ExecMainStatus",
	},
	{
		Name:        "ExecMainStartTimestamp",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property ExecMainStartTimestamp",
	},
	{
		Name:        "ExecMainExitTimestamp",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property ExecMainExitTimestamp",
	},
	{
		Name:        "ExecStart",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property ExecStart",
	},
	{
		Name:        "ExecStartPre",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property ExecStartPre",
	},
	{
		Name:        "ExecStartPost",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property ExecStartPost",
	},
	{
		Name:        "ExecStop",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property ExecStop",
	},
	{
		Name:        "ExecStopPost",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property ExecStopPost",
	},
	{
		Name:        "ExecReload",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property ExecReload",
	},
	{
		Name:        "ExecCondition",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property ExecCondition",
	},
	{
		Name:        "Type",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property Type",
	},
	{
		Name:        "Restart",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property Restart",
	},
	{
		Name:        "RestartMode",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property RestartMode",
	},
	{
		Name:        "RestartUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  2,
		Description: "systemd property RestartUSec",
	},
	{
		Name:        "RestartSteps",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property RestartSteps",
	},
	{
		Name:        "RestartMaxDelayUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  4,
		Description: "systemd property RestartMaxDelayUSec",
	},
	{
		Name:        "NRestarts",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property NRestarts",
	},
	{
		Name:        "NotifyAccess",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property NotifyAccess",
	},
	{
		Name:        "WatchdogUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  2,
		Description: "systemd property WatchdogUSec",
	},
	{
		Name:        "WatchdogTimestamp",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property WatchdogTimestamp",
	},
	{
		Name:        "TimeoutStartUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  4,
		Description: "systemd property TimeoutStartUSec",
	},
	{
		Name:        "TimeoutStopUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  5,
		Description: "systemd property TimeoutStopUSec",
	},
	{
		Name:        "TimeoutAbortUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  1,
		Description: "systemd property TimeoutAbortUSec",
	},
	{
		Name:        "RuntimeMaxUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  2,
		Description: "systemd property RuntimeMaxUSec",
	},
	{
		Name:        "RuntimeRandomizedExtraUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  3,
		Description: "systemd property RuntimeRandomizedExtraUSec",
	},
	{
		Name:        "RemainAfterExit",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property RemainAfterExit",
	},
	{
		Name:        "GuessMainPID",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property GuessMainPID",
	},
	{
		Name:        "PIDFile",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property PIDFile",
	},
	{
		Name:        "BusName",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property BusName",
	},
	{
		Name:        "FileDescriptorStoreMax",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property FileDescriptorStoreMax",
	},
	{
		Name:        "FileDescriptorStorePreserve",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property FileDescriptorStorePreserve",
	},
	{
		Name:        "StatusText",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property StatusText",
	},
	{
		Name:        "StatusErrno",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property StatusErrno",
	},
	{
		Name:        "Result",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property Result",
	},
	{
		Name:        "ReloadResult",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property ReloadResult",
	},
	{
		Name:        "CleanResult",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property CleanResult",
	},
	{
		Name:        "OOMPolicy",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property OOMPolicy",
	},
	{
		Name:        "OOMScoreAdjust",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property OOMScoreAdjust",
	},
	{
		Name:        "MemoryCurrent",
		Category:    "runtime",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property MemoryCurrent",
	},
	{
		Name:        "MemoryPeak",
		Category:    "runtime",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property MemoryPeak",
	},
	{
		Name:        "MemoryMin",
		Category:    "runtime",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property MemoryMin",
	},
	{
		Name:        "MemoryLow",
		Category:    "runtime",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property MemoryLow",
	},
	{
		Name:        "MemoryHigh",
		Category:    "runtime",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property MemoryHigh",
	},
	{
		Name:        "MemoryMax",
		Category:    "runtime",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property MemoryMax",
	},
	{
		Name:        "MemorySwapCurrent",
		Category:    "runtime",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property MemorySwapCurrent",
	},
	{
		Name:        "MemorySwapMax",
		Category:    "runtime",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property MemorySwapMax",
	},
	{
		Name:        "MemoryZSwapCurrent",
		Category:    "runtime",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property MemoryZSwapCurrent",
	},
	{
		Name:        "MemoryZSwapMax",
		Category:    "runtime",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property MemoryZSwapMax",
	},
	{
		Name:        "MemoryAccounting",
		Category:    "runtime",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property MemoryAccounting",
	},
	{
		Name:        "MemoryPressureWatch",
		Category:    "runtime",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property MemoryPressureWatch",
	},
	{
		Name:        "MemoryPressureThresholdUSec",
		Category:    "runtime",
		Kind:        "duration",
		Importance:  4,
		Description: "systemd property MemoryPressureThresholdUSec",
	},
	{
		Name:        "CPUUsageNSec",
		Category:    "runtime",
		Kind:        "duration",
		Importance:  5,
		Description: "systemd property CPUUsageNSec",
	},
	{
		Name:        "CPUAccounting",
		Category:    "runtime",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property CPUAccounting",
	},
	{
		Name:        "CPUWeight",
		Category:    "runtime",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property CPUWeight",
	},
	{
		Name:        "StartupCPUWeight",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property StartupCPUWeight",
	},
	{
		Name:        "CPUQuotaPerSecUSec",
		Category:    "runtime",
		Kind:        "duration",
		Importance:  4,
		Description: "systemd property CPUQuotaPerSecUSec",
	},
	{
		Name:        "CPUQuotaPeriodUSec",
		Category:    "runtime",
		Kind:        "duration",
		Importance:  5,
		Description: "systemd property CPUQuotaPeriodUSec",
	},
	{
		Name:        "AllowedCPUs",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property AllowedCPUs",
	},
	{
		Name:        "StartupAllowedCPUs",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property StartupAllowedCPUs",
	},
	{
		Name:        "IOAccounting",
		Category:    "runtime",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property IOAccounting",
	},
	{
		Name:        "IOWeight",
		Category:    "runtime",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property IOWeight",
	},
	{
		Name:        "StartupIOWeight",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property StartupIOWeight",
	},
	{
		Name:        "IOReadBytes",
		Category:    "runtime",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property IOReadBytes",
	},
	{
		Name:        "IOWriteBytes",
		Category:    "runtime",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property IOWriteBytes",
	},
	{
		Name:        "IOReadOperations",
		Category:    "runtime",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property IOReadOperations",
	},
	{
		Name:        "IOWriteOperations",
		Category:    "runtime",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property IOWriteOperations",
	},
	{
		Name:        "TasksCurrent",
		Category:    "runtime",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property TasksCurrent",
	},
	{
		Name:        "TasksMax",
		Category:    "runtime",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property TasksMax",
	},
	{
		Name:        "TasksAccounting",
		Category:    "runtime",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property TasksAccounting",
	},
	{
		Name:        "IPAccounting",
		Category:    "runtime",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property IPAccounting",
	},
	{
		Name:        "IPIngressBytes",
		Category:    "runtime",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property IPIngressBytes",
	},
	{
		Name:        "IPEgressBytes",
		Category:    "runtime",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property IPEgressBytes",
	},
	{
		Name:        "IPIngressPackets",
		Category:    "runtime",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property IPIngressPackets",
	},
	{
		Name:        "IPEgressPackets",
		Category:    "runtime",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property IPEgressPackets",
	},
	{
		Name:        "Delegate",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property Delegate",
	},
	{
		Name:        "DelegateControllers",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property DelegateControllers",
	},
	{
		Name:        "Slice",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property Slice",
	},
	{
		Name:        "User",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property User",
	},
	{
		Name:        "Group",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property Group",
	},
	{
		Name:        "DynamicUser",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property DynamicUser",
	},
	{
		Name:        "SupplementaryGroups",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property SupplementaryGroups",
	},
	{
		Name:        "UMask",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property UMask",
	},
	{
		Name:        "WorkingDirectory",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property WorkingDirectory",
	},
	{
		Name:        "RootDirectory",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property RootDirectory",
	},
	{
		Name:        "RootImage",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property RootImage",
	},
	{
		Name:        "PrivateTmp",
		Category:    "security",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property PrivateTmp",
	},
	{
		Name:        "PrivateDevices",
		Category:    "security",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property PrivateDevices",
	},
	{
		Name:        "PrivateNetwork",
		Category:    "security",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property PrivateNetwork",
	},
	{
		Name:        "PrivateUsers",
		Category:    "security",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property PrivateUsers",
	},
	{
		Name:        "PrivateMounts",
		Category:    "security",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property PrivateMounts",
	},
	{
		Name:        "PrivateIPC",
		Category:    "security",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property PrivateIPC",
	},
	{
		Name:        "ProtectSystem",
		Category:    "security",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property ProtectSystem",
	},
	{
		Name:        "ProtectHome",
		Category:    "security",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property ProtectHome",
	},
	{
		Name:        "ProtectKernelTunables",
		Category:    "security",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property ProtectKernelTunables",
	},
	{
		Name:        "ProtectKernelModules",
		Category:    "security",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property ProtectKernelModules",
	},
	{
		Name:        "ProtectKernelLogs",
		Category:    "security",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property ProtectKernelLogs",
	},
	{
		Name:        "ProtectControlGroups",
		Category:    "security",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property ProtectControlGroups",
	},
	{
		Name:        "ProtectClock",
		Category:    "security",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property ProtectClock",
	},
	{
		Name:        "ProtectHostname",
		Category:    "security",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property ProtectHostname",
	},
	{
		Name:        "ProtectProc",
		Category:    "security",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property ProtectProc",
	},
	{
		Name:        "ProcSubset",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property ProcSubset",
	},
	{
		Name:        "NoNewPrivileges",
		Category:    "security",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property NoNewPrivileges",
	},
	{
		Name:        "RestrictSUIDSGID",
		Category:    "security",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property RestrictSUIDSGID",
	},
	{
		Name:        "RestrictNamespaces",
		Category:    "security",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property RestrictNamespaces",
	},
	{
		Name:        "RestrictRealtime",
		Category:    "security",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property RestrictRealtime",
	},
	{
		Name:        "RestrictAddressFamilies",
		Category:    "security",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property RestrictAddressFamilies",
	},
	{
		Name:        "SystemCallFilter",
		Category:    "security",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property SystemCallFilter",
	},
	{
		Name:        "SystemCallArchitectures",
		Category:    "security",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property SystemCallArchitectures",
	},
	{
		Name:        "SystemCallErrorNumber",
		Category:    "security",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property SystemCallErrorNumber",
	},
	{
		Name:        "LockPersonality",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property LockPersonality",
	},
	{
		Name:        "MemoryDenyWriteExecute",
		Category:    "runtime",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property MemoryDenyWriteExecute",
	},
	{
		Name:        "RemoveIPC",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property RemoveIPC",
	},
	{
		Name:        "CapabilityBoundingSet",
		Category:    "security",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property CapabilityBoundingSet",
	},
	{
		Name:        "AmbientCapabilities",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property AmbientCapabilities",
	},
	{
		Name:        "SecureBits",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property SecureBits",
	},
	{
		Name:        "KeyringMode",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property KeyringMode",
	},
	{
		Name:        "SELinuxContext",
		Category:    "security",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property SELinuxContext",
	},
	{
		Name:        "AppArmorProfile",
		Category:    "security",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property AppArmorProfile",
	},
	{
		Name:        "SmackProcessLabel",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property SmackProcessLabel",
	},
	{
		Name:        "ReadWritePaths",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property ReadWritePaths",
	},
	{
		Name:        "ReadOnlyPaths",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property ReadOnlyPaths",
	},
	{
		Name:        "InaccessiblePaths",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property InaccessiblePaths",
	},
	{
		Name:        "BindPaths",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property BindPaths",
	},
	{
		Name:        "BindReadOnlyPaths",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property BindReadOnlyPaths",
	},
	{
		Name:        "TemporaryFileSystem",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property TemporaryFileSystem",
	},
	{
		Name:        "Environment",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property Environment",
	},
	{
		Name:        "EnvironmentFiles",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property EnvironmentFiles",
	},
	{
		Name:        "PassEnvironment",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property PassEnvironment",
	},
	{
		Name:        "UnsetEnvironment",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property UnsetEnvironment",
	},
	{
		Name:        "StandardInput",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property StandardInput",
	},
	{
		Name:        "StandardOutput",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property StandardOutput",
	},
	{
		Name:        "StandardError",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property StandardError",
	},
	{
		Name:        "SyslogIdentifier",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property SyslogIdentifier",
	},
	{
		Name:        "SyslogFacility",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property SyslogFacility",
	},
	{
		Name:        "SyslogLevel",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property SyslogLevel",
	},
	{
		Name:        "LogLevelMax",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property LogLevelMax",
	},
	{
		Name:        "LogRateLimitIntervalUSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  5,
		Description: "systemd property LogRateLimitIntervalUSec",
	},
	{
		Name:        "LogRateLimitBurst",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property LogRateLimitBurst",
	},
	{
		Name:        "TTYPath",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property TTYPath",
	},
	{
		Name:        "TTYReset",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property TTYReset",
	},
	{
		Name:        "TTYVHangup",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property TTYVHangup",
	},
	{
		Name:        "TTYVTDisallocate",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property TTYVTDisallocate",
	},
	{
		Name:        "KillMode",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property KillMode",
	},
	{
		Name:        "KillSignal",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property KillSignal",
	},
	{
		Name:        "RestartKillSignal",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property RestartKillSignal",
	},
	{
		Name:        "FinalKillSignal",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property FinalKillSignal",
	},
	{
		Name:        "SendSIGKILL",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property SendSIGKILL",
	},
	{
		Name:        "SendSIGHUP",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property SendSIGHUP",
	},
	{
		Name:        "KillUserProcesses",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property KillUserProcesses",
	},
	{
		Name:        "LimitNOFILE",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property LimitNOFILE",
	},
	{
		Name:        "LimitNPROC",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property LimitNPROC",
	},
	{
		Name:        "LimitCORE",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property LimitCORE",
	},
	{
		Name:        "LimitAS",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property LimitAS",
	},
	{
		Name:        "LimitRSS",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property LimitRSS",
	},
	{
		Name:        "LimitMEMLOCK",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property LimitMEMLOCK",
	},
	{
		Name:        "LimitSTACK",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property LimitSTACK",
	},
	{
		Name:        "LimitCPU",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property LimitCPU",
	},
	{
		Name:        "LimitFSIZE",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property LimitFSIZE",
	},
	{
		Name:        "LimitDATA",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property LimitDATA",
	},
	{
		Name:        "LimitSIGPENDING",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property LimitSIGPENDING",
	},
	{
		Name:        "LimitMSGQUEUE",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property LimitMSGQUEUE",
	},
	{
		Name:        "LimitNICE",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property LimitNICE",
	},
	{
		Name:        "LimitRTPRIO",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property LimitRTPRIO",
	},
	{
		Name:        "LimitRTTIME",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property LimitRTTIME",
	},
	{
		Name:        "Nice",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property Nice",
	},
	{
		Name:        "IOSchedulingClass",
		Category:    "runtime",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property IOSchedulingClass",
	},
	{
		Name:        "IOSchedulingPriority",
		Category:    "runtime",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property IOSchedulingPriority",
	},
	{
		Name:        "CPUSchedulingPolicy",
		Category:    "runtime",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property CPUSchedulingPolicy",
	},
	{
		Name:        "CPUSchedulingPriority",
		Category:    "runtime",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property CPUSchedulingPriority",
	},
	{
		Name:        "CPUSchedulingResetOnFork",
		Category:    "runtime",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property CPUSchedulingResetOnFork",
	},
	{
		Name:        "TimerSlackNSec",
		Category:    "service",
		Kind:        "duration",
		Importance:  4,
		Description: "systemd property TimerSlackNSec",
	},
	{
		Name:        "RuntimeDirectory",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property RuntimeDirectory",
	},
	{
		Name:        "RuntimeDirectoryMode",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property RuntimeDirectoryMode",
	},
	{
		Name:        "StateDirectory",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property StateDirectory",
	},
	{
		Name:        "StateDirectoryMode",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property StateDirectoryMode",
	},
	{
		Name:        "CacheDirectory",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property CacheDirectory",
	},
	{
		Name:        "CacheDirectoryMode",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property CacheDirectoryMode",
	},
	{
		Name:        "LogsDirectory",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property LogsDirectory",
	},
	{
		Name:        "LogsDirectoryMode",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property LogsDirectoryMode",
	},
	{
		Name:        "ConfigurationDirectory",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property ConfigurationDirectory",
	},
	{
		Name:        "ConfigurationDirectoryMode",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property ConfigurationDirectoryMode",
	},
	{
		Name:        "RuntimeDirectoryPreserve",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property RuntimeDirectoryPreserve",
	},
	{
		Name:        "LoadCredential",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property LoadCredential",
	},
	{
		Name:        "LoadCredentialEncrypted",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property LoadCredentialEncrypted",
	},
	{
		Name:        "SetCredential",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property SetCredential",
	},
	{
		Name:        "SetCredentialEncrypted",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property SetCredentialEncrypted",
	},
	{
		Name:        "ImportCredential",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property ImportCredential",
	},
	{
		Name:        "RootDirectoryStartOnly",
		Category:    "service",
		Kind:        "value",
		Importance:  1,
		Description: "systemd property RootDirectoryStartOnly",
	},
	{
		Name:        "MountAPIVFS",
		Category:    "service",
		Kind:        "value",
		Importance:  2,
		Description: "systemd property MountAPIVFS",
	},
	{
		Name:        "ExtensionImages",
		Category:    "service",
		Kind:        "value",
		Importance:  3,
		Description: "systemd property ExtensionImages",
	},
	{
		Name:        "ExtensionDirectories",
		Category:    "service",
		Kind:        "value",
		Importance:  4,
		Description: "systemd property ExtensionDirectories",
	},
	{
		Name:        "ExecSearchPath",
		Category:    "service",
		Kind:        "value",
		Importance:  5,
		Description: "systemd property ExecSearchPath",
	},
}

func parseFlags() Options {
	var o Options
	flag.StringVar(&o.Command, "command", "scan", "scan, inspect, failed, snapshot, diff, properties")
	flag.StringVar(&o.Unit, "unit", "", "specific service or unit")
	flag.StringVar(&o.Pattern, "match", "", "regular expression to select units")
	flag.StringVar(&o.Format, "format", "table", "table or json")
	flag.StringVar(&o.Output, "output", "", "output file")
	flag.StringVar(&o.Snapshot, "snapshot", "", "snapshot file")
	flag.StringVar(&o.Baseline, "baseline", "", "baseline snapshot file")
	flag.StringVar(&o.Since, "since", "-24h", "journal time window")
	flag.StringVar(&o.Scope, "scope", "system", "system or user")
	flag.IntVar(&o.Limit, "limit", 0, "maximum units, zero for unlimited")
	flag.IntVar(&o.JournalLines, "journal-lines", 40, "maximum journal entries per unit")
	flag.IntVar(&o.Workers, "workers", 4, "parallel inspectors")
	flag.DurationVar(&o.Timeout, "timeout", 12*time.Second, "timeout per external command")
	flag.BoolVar(&o.IncludeInactive, "all", false, "include inactive units")
	flag.BoolVar(&o.IncludeUser, "user", false, "inspect user manager")
	flag.BoolVar(&o.Deep, "deep", false, "include journals, dependencies, config hashes and process data")
	flag.BoolVar(&o.Strict, "strict", false, "exit nonzero when findings are high risk")
	flag.BoolVar(&o.Sensitive, "sensitive", false, "include potentially sensitive command and journal data")
	flag.Parse()
	if flag.NArg() > 0 && o.Unit == "" {
		o.Unit = flag.Arg(0)
	}
	if o.IncludeUser {
		o.Scope = "user"
	}
	if o.Workers < 1 {
		o.Workers = 1
	}
	if o.Workers > 32 {
		o.Workers = 32
	}
	if o.JournalLines < 0 {
		o.JournalLines = 0
	}
	if o.Timeout <= 0 {
		o.Timeout = 12 * time.Second
	}
	if o.Limit < 0 {
		o.Limit = 0
	}
	return o
}

// limitedBuffer rejects oversized command output rather than silently truncating evidence.
type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, errors.New("command output exceeds safety limit")
	}
	return b.Buffer.Write(p)
}

func execute(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_COLORS=0")
	var stdout, stderr limitedBuffer
	stdout.limit = 16 << 20
	stderr.limit = 1 << 20
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if cctx.Err() != nil {
		return stdout.String(), fmt.Errorf("%s: %w", name, cctx.Err())
	}
	if err != nil {
		return stdout.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func systemctlArgs(o Options, args ...string) []string {
	if o.Scope == "user" {
		return append([]string{"--user", "--no-pager", "--plain"}, args...)
	}
	return append([]string{"--system", "--no-pager", "--plain"}, args...)
}

func normalizeName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if !strings.Contains(name, ".") {
		name += ".service"
	}
	return name
}

func parseUnitLines(s string) []Unit {
	result := []Unit{}
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 {
			continue
		}
		if strings.HasPrefix(fields[0], "●") {
			fields = fields[1:]
		}
		if len(fields) < 4 || strings.EqualFold(fields[0], "UNIT") {
			continue
		}
		u := Unit{Name: fields[0], Load: fields[1], Active: fields[2], Sub: fields[3]}
		if len(fields) > 4 {
			u.Description = strings.Join(fields[4:], " ")
		}
		result = append(result, u)
	}
	return result
}

func listUnits(ctx context.Context, o Options) ([]Unit, error) {
	if o.Unit != "" {
		return []Unit{{Name: normalizeName(o.Unit)}}, nil
	}
	args := []string{"list-units", "--type=service", "--no-legend", "--no-pager", "--plain"}
	if o.IncludeInactive || o.Command == "failed" {
		args = append(args, "--all")
	}
	if o.Command == "failed" {
		args = append(args, "--state=failed")
	}
	out, err := execute(ctx, o.Timeout, "systemctl", systemctlArgs(o, args...)...)
	if err != nil {
		return nil, err
	}
	units := parseUnitLines(out)
	if o.Pattern != "" {
		re, e := regexp.Compile(o.Pattern)
		if e != nil {
			return nil, e
		}
		filtered := make([]Unit, 0, len(units))
		for _, u := range units {
			if re.MatchString(u.Name) {
				filtered = append(filtered, u)
			}
		}
		units = filtered
	}
	sort.Slice(units, func(i, j int) bool { return units[i].Name < units[j].Name })
	if o.Limit > 0 && len(units) > o.Limit {
		units = units[:o.Limit]
	}
	return units, nil
}

func parseProperties(raw string) map[string]string {
	props := make(map[string]string)
	var last string
	for _, line := range strings.Split(strings.TrimRight(raw, "\r\n"), "\n") {
		if idx := strings.IndexByte(line, '='); idx > 0 {
			last = line[:idx]
			props[last] = line[idx+1:]
		} else if last != "" {
			props[last] += "\n" + line
		}
	}
	return props
}

func property(ctx context.Context, o Options, name string) (map[string]string, error) {
	out, err := execute(ctx, o.Timeout, "systemctl", systemctlArgs(o, "show", "--all", "--", name)...)
	if err != nil {
		return nil, err
	}
	return parseProperties(out), nil
}

func splitUnits(value string) []string {
	value = strings.Trim(value, "[] ")
	if value == "" {
		return nil
	}
	seen := map[string]bool{}
	var result []string
	for _, v := range strings.Fields(value) {
		if !seen[v] {
			seen[v] = true
			result = append(result, v)
		}
	}
	sort.Strings(result)
	return result
}

func inspectUnit(ctx context.Context, o Options, u Unit) Unit {
	u.Properties = map[string]string{}
	props, err := property(ctx, o, u.Name)
	if err != nil {
		u.Errors = append(u.Errors, err.Error())
		u.Severity = "unknown"
		return u
	}
	u.Properties = props
	u.Description = prefer(props["Description"], u.Description)
	u.Load = prefer(props["LoadState"], u.Load)
	u.Active = prefer(props["ActiveState"], u.Active)
	u.Sub = prefer(props["SubState"], u.Sub)
	u.FileState = props["UnitFileState"]
	u.Dependencies = splitUnits(strings.Join([]string{props["Requires"], props["Wants"], props["BindsTo"]}, " "))
	u.ReverseDependencies = splitUnits(strings.Join([]string{props["RequiredBy"], props["WantedBy"]}, " "))
	if o.Deep {
		u.Configuration = configurationFiles(props)
		for _, c := range u.Configuration {
			if c.Error != "" {
				u.Errors = append(u.Errors, "configuration evidence incomplete: "+c.Path)
			}
		}
		var processErr error
		u.Processes, processErr = readProcesses(props)
		if processErr != nil {
			u.Errors = append(u.Errors, processErr.Error())
		}
		if o.JournalLines > 0 {
			entries, e := readJournal(ctx, o, u.Name)
			if e != nil {
				u.Errors = append(u.Errors, e.Error())
			} else {
				u.Journal = entries
			}
		}
	}
	u.Findings = assess(u, o.Scope)
	if !o.Sensitive {
		redact(&u)
	}
	for _, f := range u.Findings {
		u.Score += f.Weight
	}
	if u.Score > 100 {
		u.Score = 100
	}
	switch {
	case len(u.Errors) > 0 && u.Score < 25:
		u.Severity = "unknown"
	case u.Score >= 60:
		u.Severity = "high"
	case u.Score >= 25:
		u.Severity = "medium"
	default:
		u.Severity = "low"
	}
	return u
}

func prefer(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func readJournal(ctx context.Context, o Options, unit string) ([]JournalEntry, error) {
	args := []string{"--no-pager", "--output=json", "--unit", unit, "--since", o.Since, "--lines", strconv.Itoa(o.JournalLines)}
	if o.Scope == "user" {
		args = append([]string{"--user"}, args...)
	}
	raw, err := execute(ctx, o.Timeout, "journalctl", args...)
	if err != nil {
		return nil, err
	}
	entries := []JournalEntry{}
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &obj) != nil {
			continue
		}
		get := func(k string) string { var v string; _ = json.Unmarshal(obj[k], &v); return v }
		priority, e := strconv.Atoi(get("PRIORITY"))
		if e != nil || priority < 0 || priority > 7 {
			priority = -1
		}
		timestamp := get("__REALTIME_TIMESTAMP")
		if n, e := strconv.ParseInt(timestamp, 10, 64); e == nil {
			timestamp = time.UnixMicro(n).UTC().Format(time.RFC3339Nano)
		}
		entries = append(entries, JournalEntry{Timestamp: timestamp, Priority: priority, Message: get("MESSAGE"), PID: get("_PID"), Identifier: get("SYSLOG_IDENTIFIER")})
	}
	return entries, nil
}

func configurationFiles(props map[string]string) []ConfigFile {
	paths := []string{}
	for _, key := range []string{"FragmentPath", "SourcePath"} {
		if v := props[key]; v != "" {
			paths = append(paths, v)
		}
	}
	paths = append(paths, strings.Fields(props["DropInPaths"])...)
	seen := map[string]bool{}
	result := []ConfigFile{}
	for _, path := range paths {
		path = strings.Trim(path, "[]")
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		result = append(result, hashFile(path))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result
}

func hashFile(path string) ConfigFile {
	c := ConfigFile{Path: path}
	info, err := os.Stat(path)
	if err != nil {
		c.Error = err.Error()
		return c
	}
	c.Size = info.Size()
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		c.Owner = fmt.Sprintf("%d:%d", st.Uid, st.Gid)
	}
	c.Mode = info.Mode().String()
	c.Modified = info.ModTime().UTC().Format(time.RFC3339)
	if !info.Mode().IsRegular() {
		c.Error = "not a regular file"
		return c
	}
	if info.Size() > 16*1024*1024 {
		c.Error = "file exceeds 16 MiB safety limit"
		return c
	}
	f, err := os.Open(path)
	if err != nil {
		c.Error = err.Error()
		return c
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 16*1024*1024+1))
	if err != nil {
		c.Error = err.Error()
		return c
	}
	if n > 16*1024*1024 || n != info.Size() {
		c.Error = "file size changed during inspection"
		return c
	}
	c.SHA256 = hex.EncodeToString(h.Sum(nil))
	return c
}

// Enumerate descendant cgroups on unified cgroup v2 systems.
func readProcesses(props map[string]string) ([]Process, error) {
	pids := map[int]bool{}
	if pid, _ := strconv.Atoi(props["MainPID"]); pid > 0 {
		pids[pid] = true
	}
	var collectionErr error
	cg := props["ControlGroup"]
	if cg != "" && cg != "/" && strings.HasPrefix(cg, "/") {
		root := filepath.Join("/sys/fs/cgroup", filepath.Clean(cg))
		collectionErr = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				return nil
			}
			raw, err := os.ReadFile(filepath.Join(path, "cgroup.procs"))
			if err != nil {
				return err
			}
			for _, field := range strings.Fields(string(raw)) {
				if pid, e := strconv.Atoi(field); e == nil && pid > 0 {
					pids[pid] = true
				}
				if len(pids) > 4096 {
					return errors.New("process collection limit exceeded")
				}
			}
			return nil
		})
	}
	ids := make([]int, 0, len(pids))
	for pid := range pids {
		ids = append(ids, pid)
	}
	sort.Ints(ids)
	var result []Process
	for _, pid := range ids {
		p, err := readProcess(pid)
		if err == nil {
			result = append(result, p)
		} else if collectionErr == nil {
			collectionErr = err
		}
	}
	return result, collectionErr
}

// Conservative default: omit entire potentially sensitive fields, not just known token patterns.
func redact(u *Unit) {
	for k := range u.Properties {
		if strings.HasPrefix(k, "Exec") && strings.Contains(u.Properties[k], "argv[]=") || strings.Contains(k, "Environment") || strings.Contains(k, "Credential") || strings.HasPrefix(k, "SetCredential") || k == "StatusText" {
			u.Properties[k] = "[redacted]"
		}
	}
	for i := range u.Processes {
		u.Processes[i].Command = ""
	}
	for i := range u.Journal {
		u.Journal[i].Message = "[redacted]"
	}
}

func readProcess(pid int) (Process, error) {
	p := Process{PID: pid}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return p, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		val := strings.TrimSpace(parts[1])
		fields := strings.Fields(val)
		switch parts[0] {
		case "Name":
			p.Name = val
		case "State":
			if len(fields) > 0 {
				p.State = fields[0]
			}
		case "PPid":
			p.PPID, _ = strconv.Atoi(val)
		case "Threads":
			p.Threads, _ = strconv.Atoi(val)
		case "VmRSS":
			if len(fields) > 0 {
				n, _ := strconv.ParseUint(fields[0], 10, 64)
				p.RSSBytes = n * 1024
			}
		}
	}
	cmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err == nil {
		p.Command = strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " "))
	}
	return p, nil
}

func addFinding(findings *[]Finding, code, severity, message string, weight int) {
	*findings = append(*findings, Finding{Code: code, Severity: severity, Message: message, Weight: weight})
}

func assess(u Unit, scope string) []Finding {
	p := u.Properties
	findings := []Finding{}
	if u.Active == "failed" {
		addFinding(&findings, "FAILED", "critical", "Unit is in failed state", 65)
	}
	if u.Load == "not-found" || u.Load == "error" {
		addFinding(&findings, "LOAD", "high", "Unit cannot be loaded", 45)
	}
	if p["Result"] != "" && p["Result"] != "success" {
		addFinding(&findings, "RESULT", "high", "Last service result: "+p["Result"], 35)
	}
	if n, _ := strconv.Atoi(p["NRestarts"]); n >= 10 {
		addFinding(&findings, "RESTART_COUNT", "medium", fmt.Sprintf("Cumulative automatic restart count: %d", n), 20)
	} else if n >= 3 {
		addFinding(&findings, "RESTARTS", "medium", fmt.Sprintf("Service has restarted %d times", n), 20)
	}
	if p["NeedDaemonReload"] == "yes" {
		addFinding(&findings, "DAEMON_RELOAD", "medium", "Unit definition changed and manager reload is needed", 20)
	}
	if scope == "system" && (p["User"] == "root" || (p["User"] == "" && u.Active == "active")) {
		if p["NoNewPrivileges"] == "no" && p["DynamicUser"] != "yes" {
			addFinding(&findings, "PRIVILEGE", "low", "Privileged service without NoNewPrivileges", 8)
		}
	}
	if p["ProtectSystem"] == "no" && p["PrivateTmp"] == "no" && p["NoNewPrivileges"] == "no" {
		addFinding(&findings, "HARDENING", "low", "Limited systemd sandboxing options enabled", 8)
	}
	if p["MemoryAccounting"] == "yes" && p["MemoryMax"] != "" && p["MemoryMax"] != "infinity" {
		cur, _ := strconv.ParseUint(p["MemoryCurrent"], 10, 64)
		max, _ := strconv.ParseUint(p["MemoryMax"], 10, 64)
		if max > 0 && cur > max-max/10 {
			addFinding(&findings, "MEMORY", "medium", "Memory usage exceeds 90 percent of configured limit", 25)
		}
	}
	if p["OOMResult"] != "" && p["OOMResult"] != "success" {
		addFinding(&findings, "OOM", "high", "Out-of-memory event reported", 30)
	}
	for _, j := range u.Journal {
		if j.Priority >= 0 && j.Priority <= 3 && j.Message != "" {
			addFinding(&findings, "JOURNAL_ERROR", "low", "Recent high-priority journal message (inspect journal for details)", 4)
			break
		}
	}
	for _, c := range u.Configuration {
		if c.Error != "" {
			addFinding(&findings, "CONFIG_READ", "low", "Could not inspect "+c.Path, 5)
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Weight == findings[j].Weight {
			return findings[i].Code < findings[j].Code
		}
		return findings[i].Weight > findings[j].Weight
	})
	return findings
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

func collect(ctx context.Context, o Options) (Report, error) {
	host, _ := os.Hostname()
	report := Report{Version: "1.1.0", Host: host, Generated: time.Now().UTC().Format(time.RFC3339Nano), Command: o.Command, Scope: o.Scope, Units: []Unit{}}
	units, err := listUnits(ctx, o)
	if err != nil {
		return report, err
	}
	type item struct {
		index int
		unit  Unit
	}
	jobs := make(chan item)
	results := make(chan item, len(units))
	var wg sync.WaitGroup
	for i := 0; i < o.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range jobs {
				results <- item{task.index, inspectUnit(ctx, o, task.unit)}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for i, u := range units {
			select {
			case <-ctx.Done():
				return
			case jobs <- item{i, u}:
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()
	ordered := make([]Unit, len(units))
	for item := range results {
		ordered[item.index] = item.unit
	}
	report.Units = ordered
	for _, u := range report.Units {
		report.Summary.Total++
		if len(u.Errors) > 0 {
			report.Summary.Incomplete++
		}
		switch u.Active {
		case "active":
			report.Summary.Active++
		case "failed":
			report.Summary.Failed++
		default:
			report.Summary.Inactive++
		}
		switch u.Severity {
		case "high":
			report.Summary.HighRisk++
		case "medium":
			report.Summary.MediumRisk++
		}
		report.Summary.Findings += len(u.Findings)
	}
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	return report, nil
}

func saveJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if path == "" || path == "-" {
		_, err = os.Stdout.Write(raw)
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".unit-forensics-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err = tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func loadReport(path string) (Report, error) {
	var report Report
	f, err := os.Open(path)
	if err != nil {
		return report, err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 64*1024*1024))
	err = dec.Decode(&report)
	return report, err
}

func compare(before, after Report) DiffReport {
	d := DiffReport{Generated: time.Now().UTC().Format(time.RFC3339), Before: before.Generated, After: after.Generated, Changes: []Change{}}
	old := map[string]Unit{}
	now := map[string]Unit{}
	for _, u := range before.Units {
		old[u.Name] = u
	}
	for _, u := range after.Units {
		now[u.Name] = u
	}
	names := map[string]bool{}
	for n := range old {
		names[n] = true
	}
	for n := range now {
		names[n] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, name := range sorted {
		a, aok := old[name]
		b, bok := now[name]
		if !aok {
			d.Changes = append(d.Changes, Change{Unit: name, Kind: "added"})
			continue
		}
		if !bok {
			d.Changes = append(d.Changes, Change{Unit: name, Kind: "removed"})
			continue
		}
		if a.Severity == "unknown" || b.Severity == "unknown" {
			d.Changes = append(d.Changes, Change{Unit: name, Kind: "incomplete"})
			continue
		}
		fields := [][3]string{{"active", a.Active, b.Active}, {"sub", a.Sub, b.Sub}, {"load", a.Load, b.Load}, {"file_state", a.FileState, b.FileState}, {"risk", strconv.Itoa(a.Score), strconv.Itoa(b.Score)}}
		for _, v := range fields {
			if v[1] != v[2] {
				d.Changes = append(d.Changes, Change{Unit: name, Kind: "changed", Field: v[0], Before: v[1], After: v[2]})
			}
		}
		for _, k := range []string{"FragmentPath", "MainPID", "NRestarts", "ExecMainStatus", "Result", "NeedDaemonReload", "MemoryMax", "CPUQuotaPerSecUSec", "ProtectSystem", "NoNewPrivileges"} {
			if a.Properties[k] != b.Properties[k] {
				d.Changes = append(d.Changes, Change{Unit: name, Kind: "property", Field: k, Before: a.Properties[k], After: b.Properties[k]})
			}
		}
		ac, bc := map[string]ConfigFile{}, map[string]ConfigFile{}
		for _, c := range a.Configuration {
			ac[c.Path] = c
		}
		for _, c := range b.Configuration {
			bc[c.Path] = c
		}
		paths := map[string]bool{}
		for k := range ac {
			paths[k] = true
		}
		for k := range bc {
			paths[k] = true
		}
		keys := make([]string, 0, len(paths))
		for k := range paths {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			x, xok := ac[k]
			y, yok := bc[k]
			kind := ""
			before, after := "", ""
			switch {
			case !xok:
				kind = "configuration_added"
				after = y.SHA256
			case !yok:
				kind = "configuration_removed"
				before = x.SHA256
			case x.Error != "" || y.Error != "":
				kind = "configuration_incomplete"
				before = x.Error
				after = y.Error
			case x.SHA256 != y.SHA256 || x.Mode != y.Mode || x.Owner != y.Owner:
				kind = "configuration_changed"
				before = x.SHA256 + " " + x.Mode + " " + x.Owner
				after = y.SHA256 + " " + y.Mode + " " + y.Owner
			}
			if kind != "" {
				d.Changes = append(d.Changes, Change{Unit: name, Kind: kind, Field: k, Before: before, After: after})
			}
		}
	}
	return d
}

func printTable(w io.Writer, r Report) {
	fmt.Fprintf(w, "unit-forensics %s  host=%s  scope=%s\n", r.Version, r.Host, r.Scope)
	fmt.Fprintf(w, "Generated: %s\n", r.Generated)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "UNIT\tLOAD\tACTIVE\tSUB\tRISK\tSEVERITY\tFINDINGS")
	for _, u := range r.Units {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%d\n", u.Name, u.Load, u.Active, u.Sub, u.Score, u.Severity, len(u.Findings))
	}
	tw.Flush()
	fmt.Fprintf(w, "Incomplete inspections: %d\n", r.Summary.Incomplete)
	fmt.Fprintf(w, "Total=%d Active=%d Inactive=%d Failed=%d HighRisk=%d MediumRisk=%d Findings=%d\n", r.Summary.Total, r.Summary.Active, r.Summary.Inactive, r.Summary.Failed, r.Summary.HighRisk, r.Summary.MediumRisk, r.Summary.Findings)
}

func printDetails(w io.Writer, r Report) {
	for _, u := range r.Units {
		fmt.Fprintf(w, "\n%s\n%s\n", u.Name, strings.Repeat("=", len(u.Name)))
		fmt.Fprintf(w, "Description: %s\nState: %s/%s  Load: %s  Risk: %d (%s)\n", u.Description, u.Active, u.Sub, u.Load, u.Score, u.Severity)
		keys := make([]string, 0, len(u.Properties))
		for k := range u.Properties {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if u.Properties[k] != "" {
				fmt.Fprintf(w, "  %s=%s\n", k, truncate(u.Properties[k], 300))
			}
		}
		for _, f := range u.Findings {
			fmt.Fprintf(w, "Finding [%s] %s: %s\n", f.Severity, f.Code, f.Message)
		}
		for _, c := range u.Configuration {
			fmt.Fprintf(w, "Config %s sha256=%s %s\n", c.Path, c.SHA256, c.Error)
		}
		for _, p := range u.Processes {
			fmt.Fprintf(w, "Process pid=%d ppid=%d rss=%d command=%s\n", p.PID, p.PPID, p.RSSBytes, p.Command)
		}
		for _, j := range u.Journal {
			fmt.Fprintf(w, "Journal %s priority=%d %s\n", j.Timestamp, j.Priority, j.Message)
		}
		for _, e := range u.Errors {
			fmt.Fprintf(w, "Error: %s\n", e)
		}
	}
}

func printDiff(w io.Writer, d DiffReport) {
	fmt.Fprintf(w, "Changes: %d\n", len(d.Changes))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "UNIT\tKIND\tFIELD\tBEFORE\tAFTER")
	for _, c := range d.Changes {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.Unit, c.Kind, c.Field, truncate(c.Before, 60), truncate(c.After, 60))
	}
	tw.Flush()
}

func outputWriter(path string) (io.Writer, func() error, error) {
	if path == "" || path == "-" {
		return os.Stdout, func() error { return nil }, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return nil, nil, err
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, f.Close, nil
}

func run(ctx context.Context, o Options) error {
	if o.Scope != "system" && o.Scope != "user" {
		return errors.New("scope must be system or user")
	}
	if o.Format != "table" && o.Format != "json" {
		return errors.New("format must be table or json")
	}
	if o.Command == "properties" {
		w, closeFn, err := outputWriter(o.Output)
		if err != nil {
			return err
		}
		defer closeFn()
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tCATEGORY\tTYPE\tIMPORTANCE\tDESCRIPTION")
		for _, p := range propertySpecs {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", p.Name, p.Category, p.Kind, p.Importance, p.Description)
		}
		return tw.Flush()
	}
	if o.Command == "diff" {
		if o.Baseline == "" || o.Snapshot == "" {
			return errors.New("diff requires -baseline and -snapshot")
		}
		a, err := loadReport(o.Baseline)
		if err != nil {
			return err
		}
		b, err := loadReport(o.Snapshot)
		if err != nil {
			return err
		}
		d := compare(a, b)
		if o.Format == "json" {
			return saveJSON(o.Output, d)
		}
		w, closeFn, err := outputWriter(o.Output)
		if err != nil {
			return err
		}
		defer closeFn()
		printDiff(w, d)
		return nil
	}
	switch o.Command {
	case "scan", "inspect", "failed", "snapshot":
	default:
		return fmt.Errorf("unknown command %q", o.Command)
	}
	if o.Command == "inspect" && o.Unit == "" {
		return errors.New("inspect requires -unit")
	}
	if o.Command == "snapshot" {
		o.Deep = true
	}
	if o.Command == "snapshot" && o.Snapshot == "" {
		return errors.New("snapshot requires -snapshot path")
	}
	report, err := collect(ctx, o)
	if err != nil {
		return err
	}
	if o.Command == "snapshot" {
		if err := saveJSON(o.Snapshot, report); err != nil {
			return err
		}
		if o.Strict && (report.Summary.HighRisk > 0 || report.Summary.Incomplete > 0) {
			return errors.New("snapshot contains high risk or incomplete inspections")
		}
		return nil
	}
	if o.Format == "json" {
		if err = saveJSON(o.Output, report); err != nil {
			return err
		}
	} else {
		w, closeFn, e := outputWriter(o.Output)
		if e != nil {
			return e
		}
		defer closeFn()
		printTable(w, report)
		if o.Command == "inspect" {
			printDetails(w, report)
		}
	}
	if o.Strict && report.Summary.Incomplete > 0 {
		return fmt.Errorf("%d incomplete inspections", report.Summary.Incomplete)
	}
	if o.Strict && report.Summary.HighRisk > 0 {
		return fmt.Errorf("%d high risk services found", report.Summary.HighRisk)
	}
	return nil
}

func main() {
	o := parseFlags()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, o); err != nil {
		fmt.Fprintln(os.Stderr, "unit-forensics:", err)
		os.Exit(1)
	}
}
