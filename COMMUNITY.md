# Community integration catalog

The additional 50 services are grouped and searchable on Integrations. Turn on Show community catalog to browse unconfigured services. Save URL, optional authentication secret, and optionally a documented GET path and numeric JSON field. Native probes validate the expected response shape; endpoint-only probes merely confirm a 2xx HTTP response, not internal service health. They do not make changes. Service versions, authentication and reverse-proxy path requirements vary: click each documentation link. Supply explicit https:// when TLS is required, and authorized local addresses only; never expose insecure Docker TCP sockets or other administration interfaces. Docker requires an explicitly configured restricted, read-only API proxy. Use a documented status endpoint with no side effects. Optional bearer tokens for generic HTTP probes are intended for authenticated proxies; no form-login simulation is provided. Use custom monitors for unsupported API authentication or paths where practical.

Catalog informed by the [Homepage service widget catalog](https://gethomepage.dev/widgets/) and [Awesome Selfhosted](https://awesome-selfhosted.net/). Selection is based on practical fit to a media/homelab operations stack, not a statistical popularity ranking. Tested with mock/local responses, not against 50 live installed services.

| Service | Category | Default capability | Docs |
|---|---|---|---|
| Docker Engine | Containers | Read-only API/exporter telemetry | [Project docs](https://docs.docker.com/reference/api/engine/) |
| Portainer | Containers | Read-only API/exporter telemetry | [Project docs](https://docs.portainer.io/api/docs) |
| Dockge | Containers | Endpoint reachability | [Project docs](https://github.com/louislam/dockge) |
| Dozzle | Containers | Endpoint reachability | [Project docs](https://dozzle.dev/) |
| Komodo | Containers | Endpoint reachability | [Project docs](https://komo.do/) |
| Kubernetes | Containers | Read-only API/exporter telemetry | [Project docs](https://kubernetes.io/docs/reference/kubernetes-api/) |
| Proxmox VE | Virtualization | Read-only API/exporter telemetry | [Project docs](https://pve.proxmox.com/pve-docs/api-viewer/) |
| Proxmox Backup Server | Virtualization | Read-only API/exporter telemetry | [Project docs](https://pbs.proxmox.com/docs/) |
| TrueNAS | Storage | Endpoint reachability | [Project docs](https://api.truenas.com/) |
| Synology DSM | Storage | Endpoint reachability | [Project docs](https://www.synology.com/en-us/dsm) |
| QNAP | Storage | Endpoint reachability | [Project docs](https://www.qnap.com/) |
| OpenMediaVault | Storage | Endpoint reachability | [Project docs](https://www.openmediavault.org/) |
| Linux / NAS node exporter | Infrastructure | Read-only API/exporter telemetry | [Project docs](https://github.com/prometheus/node_exporter) |
| Netdata | Monitoring | Read-only API/exporter telemetry | [Project docs](https://learn.netdata.cloud/) |
| Glances | Monitoring | Read-only API/exporter telemetry | [Project docs](https://glances.readthedocs.io/) |
| Beszel | Monitoring | Endpoint reachability | [Project docs](https://beszel.dev/) |
| Scrutiny | Monitoring | Endpoint reachability | [Project docs](https://github.com/AnalogJ/scrutiny) |
| Uptime Kuma | Monitoring | Endpoint reachability | [Project docs](https://github.com/louislam/uptime-kuma) |
| Gatus | Monitoring | Read-only API/exporter telemetry | [Project docs](https://github.com/TwiN/gatus) |
| Checkmk | Monitoring | Endpoint reachability | [Project docs](https://docs.checkmk.com/) |
| Zabbix | Monitoring | Endpoint reachability | [Project docs](https://www.zabbix.com/documentation/) |
| Speedtest Tracker | Monitoring | Endpoint reachability | [Project docs](https://docs.speedtest-tracker.dev/) |
| UniFi Network | Network | Endpoint reachability | [Project docs](https://developer.ui.com/) |
| OPNsense | Network | Endpoint reachability | [Project docs](https://docs.opnsense.org/development/api.html) |
| pfSense | Network | Endpoint reachability | [Project docs](https://docs.netgate.com/pfsense/) |
| AdGuard Home | Network | Endpoint reachability | [Project docs](https://github.com/AdguardTeam/AdGuardHome) |
| Pi-hole | Network | Endpoint reachability | [Project docs](https://docs.pi-hole.net/api/) |
| Technitium DNS | Network | Endpoint reachability | [Project docs](https://technitium.com/dns/) |
| Tailscale | Network | Endpoint reachability | [Project docs](https://tailscale.com/kb/) |
| Headscale | Network | Endpoint reachability | [Project docs](https://headscale.net/) |
| Traefik | Network | Read-only API/exporter telemetry | [Project docs](https://doc.traefik.io/traefik/operations/api/) |
| Nginx Proxy Manager | Network | Endpoint reachability | [Project docs](https://nginxproxymanager.com/) |
| Caddy reverse proxy | Network | Endpoint reachability | [Project docs](https://caddyserver.com/docs/) |
| qBittorrent | Downloads | Endpoint reachability | [Project docs](https://github.com/qbittorrent/qBittorrent/wiki) |
| Transmission | Downloads | Endpoint reachability | [Project docs](https://transmissionbt.com/) |
| NZBGet | Downloads | Endpoint reachability | [Project docs](https://nzbget.com/) |
| Deluge | Downloads | Endpoint reachability | [Project docs](https://deluge-torrent.org/) |
| Autobrr | Downloads | Endpoint reachability | [Project docs](https://autobrr.com/) |
| Jackett | Downloads | Endpoint reachability | [Project docs](https://github.com/Jackett/Jackett) |
| Jellyfin | Media | Read-only API/exporter telemetry | [Project docs](https://api.jellyfin.org/) |
| Emby | Media | Read-only API/exporter telemetry | [Project docs](https://dev.emby.media/) |
| Audiobookshelf | Media | Read-only API/exporter telemetry | [Project docs](https://api.audiobookshelf.org/) |
| Navidrome | Media | Endpoint reachability | [Project docs](https://www.navidrome.org/) |
| Immich | Media | Read-only API/exporter telemetry | [Project docs](https://api.immich.app/) |
| Nextcloud | Productivity | Read-only API/exporter telemetry | [Project docs](https://docs.nextcloud.com/) |
| Syncthing | Storage | Read-only API/exporter telemetry | [Project docs](https://docs.syncthing.net/dev/rest.html) |
| Backrest | Backups | Endpoint reachability | [Project docs](https://github.com/garethgeorge/backrest) |
| Kopia | Backups | Endpoint reachability | [Project docs](https://kopia.io/) |
| Gitea | Productivity | Read-only API/exporter telemetry | [Project docs](https://docs.gitea.com/api/) |
| Paperless-ngx | Productivity | Read-only API/exporter telemetry | [Project docs](https://docs.paperless-ngx.com/api/) |
