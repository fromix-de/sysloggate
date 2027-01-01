package web

import (
	"embed"
	"errors"
	"html/template"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/anomaly"
	"github.com/fromix-de/sysloggate/internal/config"
	"github.com/fromix-de/sysloggate/internal/delivery"
	"github.com/fromix-de/sysloggate/internal/ingest"
	"github.com/fromix-de/sysloggate/internal/report"
	"github.com/fromix-de/sysloggate/internal/settings"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/syslogconf"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

//go:embed templates/*.html static
var files embed.FS

var (
	// errCertificate: an action of the certificate helper failed.
	errCertificate = errors.New("certificate action failed")
	// errNoLongerOpen: the message needs no decision, because its source was
	// approved or changed in the meantime.
	errNoLongerOpen = errors.New("the message needs no decision any more")
)

// Product describes syslogGate to the common web interface.
func Product() webui.Product {
	return webui.Product{
		Info: config.Product,
		Branding: webui.Branding{Logo: "logo.svg", Width: 827, Height: 306, Mark: 265, Favicon: "favicon.svg", FaviconType: "image/svg+xml",
			ThemeCookie: "slg_theme"},
		Files:        files,
		Funcs:        templateFuncs,
		Navigation:   navigation,
		Searches:     []webui.JumpSearch{{Path: "/log", LabelKey: "jump.search_log"}, {Path: "/clients", LabelKey: "jump.search_clients"}},
		SettingsTabs: []string{"listeners", "targets", "certificates", "messages", webui.TabApprovals, webui.TabDisplay, webui.TabWeb, webui.TabDirectory, webui.TabAnomalies, webui.TabNotifications, webui.TabBackup, webui.TabRetention, webui.TabFile},
		TabPlaces: map[string]webui.SettingsPlace{
			"listeners":    {Group: webui.SettingsGroupNetwork, Rank: 30},
			"targets":      {Group: webui.SettingsGroupNetwork, Rank: 40},
			"certificates": {Group: webui.SettingsGroupSecurity, Rank: 10},
			"messages":     {Group: webui.SettingsGroupWork, Rank: 5},
		},
		Uploads: []string{certificatesPath + "/server/install", certificatesPath + "/client/install",
			certificatesPath + "/sources/trust", certificatesPath + "/targets/trust"},
		Indicators:   anomaly.Keys,
		NotifyEvents: settings.NotifyEvents,
		ReportColors: report.Palette,
		ErrorKeys:    errorKeys,
	}
}

// navigation is the side menu.
var navigation = []webui.NavSection{
	webui.NavStart,
	{LabelKey: "nav.section.sources", Items: []webui.NavItem{
		{Path: "/clients", LabelKey: "nav.clients"},
		{Path: "/networks", LabelKey: "networks.title"},
		{Path: "/groups", LabelKey: "nav.groups"},
		{Path: "/profiles", LabelKey: "nav.profiles"},
	}},
	{LabelKey: "nav.section.evaluation", Items: []webui.NavItem{
		{Path: "/stats", LabelKey: "nav.stats"},
		{Path: "/audit", LabelKey: "nav.audit", Right: core.RightAudit},
	}},
	webui.NavSystem,
}

// errorKeys are the message keys of the errors of syslogGate.
var errorKeys = []webui.ErrorKey{
	{Err: store.ErrInvalidPolicy, Key: "invalid_policy"},
	{Err: store.ErrGroupInUse, Key: "group_in_use"},
	{Err: store.ErrGroupOfTarget, Key: "group_of_target"},
	{Err: errNoTargetGroup, Key: "no_target_group"},
	{Err: store.ErrInvalidEndpoint, Key: "invalid_endpoint"},
	{Err: store.ErrPrivilegedPort, Key: "privileged_port"},
	{Err: store.ErrListenerInUse, Key: "listener_in_use"},
	{Err: syslogconf.ErrRejected, Key: "syslog_rejected"},
	{Err: syslogconf.ErrNotReloaded, Key: "syslog_not_reloaded"},
	{Err: syslogconf.ErrUnsafeValue, Key: "syslog_rejected"},
	{Err: tlscert.ErrNoServerCertificate, Key: "no_server_certificate"},
	{Err: tlscert.ErrNoClientCertificate, Key: "no_client_certificate"},
	{Err: tlscert.ErrNoSourcesCA, Key: "no_sources_ca"},
	{Err: tlscert.ErrNoTargetsCA, Key: "no_targets_ca"},
	{Err: tlscert.ErrBundleContent, Key: "bundle_content"},
	{Err: tlscert.ErrBundleNotCA, Key: "bundle_not_ca"},
	{Err: tlscert.ErrBundleCount, Key: "bundle_count"},
	{Err: errCertificate, Key: "certificate"},
	{Err: errNoLongerOpen, Key: "no_longer_open"},
}

// templateFuncs are the template functions of syslogGate.
var templateFuncs = template.FuncMap{
	"rowctx": func(page webui.Page, row logRow) rowContext {
		return rowContext{Page: page, Row: row}
	},
	"messagectx": func(page webui.Page, message store.Message) rowContext {
		return rowContext{Page: page, Row: logRow{View: ingest.View{Message: message}}}
	},
	"indicatorctx": func(page webui.Page, key string, value, standard any) indicatorContext {
		return indicatorContext{Page: page, Key: key, Value: value, Default: standard}
	},
	"certctx": func(page webui.Page, view certView) certContext {
		return certContext{Page: page, View: view}
	},
	"excerpt":        excerpt,
	"keepchoices":    func() []settings.KeepAccepted { return settings.KeepChoices },
	"deliverystates": func() []delivery.State { return delivery.States },
	// sourcepath is the page of a source or of the network that covers it.
	"sourcepath": func(source store.Source) string {
		if source.NetworkID != 0 {
			return webui.NetworkPath(source.NetworkID)
		}
		return webui.ClientPath(source.ID)
	},
	"modes": func() []store.Mode { return store.Modes },
}

// indicatorContext is the input of the cells of an indicator in the
// settings. Key is the indicator, Value the setting shown in the cell.
type indicatorContext struct {
	Page  webui.Page
	Key   string
	Value any
	// Default is the standard of a threshold.
	Default any
}

// fieldLabels name the settings of syslogGate in messages.
var fieldLabels = map[string]string{"messages.keep_accepted": "settings.keep_accepted"}
