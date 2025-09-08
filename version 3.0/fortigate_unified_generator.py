#!/usr/bin/env python3
import csv
import argparse
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Set
import ipaddress
import json

DEFAULTS = {
    "srcintf": "DIBAM_CPD",
    "dstintf": "Internet",
    "srcaddr": "all",
    "dstaddr": "Chile",
    "action": "accept",
    "schedule": "always",
    "utm-status": "enable",
    "profile-protocol-options": "custom-default",
    "ssl-ssh-profile": "certificate-inspection AIC",
    "av-profile": "Basico_Flow",
    "webfilter-profile": "Basico_ID117",
    "dnsfilter-profile": "default",
    "application-list": "Basico",
    "logtraffic": "all",
    "nat": "enable",
    "ippool": "enable",
    "poolname": "186.67.125.2",
}

def parse_args():
    ap = argparse.ArgumentParser(description='FortiGate unified generator: addresses + services + policies + move cascade')
    ap.add_argument('--addresses-csv', help='CSV with addresses (optional)')
    ap.add_argument('--rules-csv', required=True, help='CSV with services/ports and per-policy overrides')
    ap.add_argument('--out', required=True, help='Output FortiGate CLI .txt')
    ap.add_argument('--policy-id-start', type=int, default=1171000, help='Starting policy ID (default 1171000)')
    ap.add_argument('--move-before', type=int, default=None, help='Anchor Policy ID to move first policy before (optional)')
    ap.add_argument('--overrides', type=str, default=None, help='Global overrides in JSON (e.g., {"dstaddr":"all"})')
    return ap.parse_args()

def detect_delimiter(line: str) -> str:
    return ';' if line.count(';') > line.count(',') else ','

def load_csv_rows(path: Path) -> List[Dict[str, str]]:
    with path.open('r', encoding='utf-8-sig') as f:
        first = f.readline()
        if not first:
            return []
        delim = detect_delimiter(first)
        f.seek(0)
        rdr = csv.DictReader(f, delimiter=delim)
        rows = []
        for row in rdr:
            norm = {}
            for k, v in row.items():
                if k is None:
                    continue
                nk = k.strip().lower()
                nv = (v.strip() if isinstance(v, str) else v)
                norm[nk] = nv
            rows.append(norm)
        return rows

def norm_bool(val: Optional[str]) -> Optional[str]:
    if val is None:
        return None
    vs = str(val).strip().lower()
    if vs in ('enable','enabled','true','1','yes','si','sí'):
        return 'enable'
    if vs in ('disable','disabled','false','0','no'):
        return 'disable'
    return val

def merge_defaults(global_overrides: Optional[Dict[str, str]]) -> Dict[str, str]:
    merged = dict(DEFAULTS)
    if global_overrides:
        for k, v in global_overrides.items():
            if v is None or str(v).strip() == '':
                continue
            if k in ('nat','ippool'):
                merged[k] = norm_bool(v) or merged[k]
            else:
                merged[k] = str(v)
    return merged

def cidr_to_ip_mask(s: str):
    try:
        net = ipaddress.ip_network(s, strict=False)
        return (str(net.network_address), str(net.netmask))
    except Exception:
        return None

def parse_subnet_field(s: str) -> str:
    s = s.strip()
    if '/' in s:
        converted = cidr_to_ip_mask(s)
        if converted:
            return f'{converted[0]} {converted[1]}'
    return s

def interpret_proto(cell: Optional[str]) -> str:
    if cell is None or str(cell).strip() == '':
        return 'TCP_UDP'
    u = str(cell).strip().upper()
    if u in ('TCP','UDP'):
        return u
    return 'TCP_UDP'

def parse_service_name(name: str):
    s = name.strip()
    u = s.upper()
    proto = 'TCP_UDP'
    port = None
    if u.startswith('SRV_TCP_UDP_'):
        proto = 'TCP_UDP'
        try: port = int(u.split('SRV_TCP_UDP_')[1])
        except: port = None
    elif u.startswith('SRV_TCP_'):
        proto = 'TCP'
        try: port = int(u.split('SRV_TCP_')[1])
        except: port = None
    elif u.startswith('SRV_UDP_'):
        proto = 'UDP'
        try: port = int(u.split('SRV_UDP_')[1])
        except: port = None
    return s, port, proto

def make_service_name_from_port(port: int, proto: str) -> str:
    if proto == 'TCP':
        return f'SRV_TCP_{port}'
    if proto == 'UDP':
        return f'SRV_UDP_{port}'
    return f'SRV_TCP_UDP_{port}'

def make_policy_name_from_port(port: int, proto: str) -> str:
    if proto == 'TCP':
        return f'POL_117_TCP_{port}'
    if proto == 'UDP':
        return f'POL_117_UDP_{port}'
    return f'POL_117_TCP_UDP_{port}'

def build_cli(address_rows, rule_rows, policy_id_start, anchor, defaults) -> str:
    lines: List[str] = []
    lines.append('config vdom')
    lines.append('    edit root')

    # Addresses
    addr_defs = []
    seen_addr: Set[str] = set()
    for row in address_rows or []:
        name = row.get('address') or row.get('name')
        subnet = row.get('subnet')
        comment = row.get('comment') or ''
        if not name or not subnet:
            continue
        key = name.strip()
        if key in seen_addr:
            continue
        seen_addr.add(key)
        addr_defs.append((name.strip(), parse_subnet_field(subnet), comment))

    if addr_defs:
        lines.append('        config firewall address')
        for name, subnet, comment in addr_defs:
            lines.append(f'            edit "{name}"')
            lines.append(f'                set subnet {subnet}')
            if comment:
                lines.append(f'                set comment "{comment}"')
            lines.append('            next')
        lines.append('        end')
        lines.append('')

    # Services & policies
    services = []
    seen_services = set()
    policies = []

    next_id = policy_id_start
    for row in rule_rows:
        service_cell = row.get('service')
        port_cell = row.get('port')
        proto = interpret_proto(row.get('protocol'))

        if service_cell and service_cell.strip():
            svc_name, port, proto_type = parse_service_name(service_cell)
            if port is None and port_cell:
                try: port = int(port_cell)
                except: port = None
        else:
            port = None
            if port_cell:
                try: port = int(port_cell)
                except: port = None
            if port is None:
                continue
            proto_type = proto
            svc_name = make_service_name_from_port(port, proto_type)

        if svc_name not in seen_services:
            seen_services.add(svc_name)
            services.append((svc_name, port, proto_type))

        attrs = dict(defaults)
        for key in list(attrs.keys()) + ['name']:
            if key in row and row[key] not in (None, ''):
                val = row[key]
                if key in ('nat','ippool'):
                    nv = ('enable' if str(val).strip().lower() in ('enable','enabled','true','1','yes','si','sí') else
                          'disable' if str(val).strip().lower() in ('disable','disabled','false','0','no') else str(val))
                    attrs[key] = nv or attrs[key]
                else:
                    attrs[key] = val

        if row.get('name'):
            pol_name = row['name']
        else:
            if service_cell and service_cell.strip():
                _, p2, pt2 = parse_service_name(service_cell)
                if p2 is None:
                    pol_name = f"POL_117_{svc_name.replace('SRV_', '')}"
                else:
                    pol_name = make_policy_name_from_port(p2, pt2)
            else:
                pol_name = make_policy_name_from_port(port, proto_type)

        policies.append({
            'id': str(next_id),
            'name': pol_name,
            'service': svc_name,
            **attrs,
        })
        next_id += 1

    # Services block
    lines.append('        config firewall service custom')
    for svc_name, port, proto in services:
        lines.append(f'            edit "{svc_name}"')
        if proto == 'TCP':
            if port is not None:
                lines.append(f'                set tcp-portrange {port}')
        elif proto == 'UDP':
            if port is not None:
                lines.append(f'                set udp-portrange {port}')
        else:
            if port is not None:
                lines.append(f'                set tcp-portrange {port}')
                lines.append(f'                set udp-portrange {port}')
        lines.append('            next')
    lines.append('        end')

    # Policies
    lines.append('')
    lines.append('        config firewall policy')
    for p in policies:
        lines.append(f"            edit {p['id']}")
        lines.append(f"                set name \"{p['name']}\"")
        lines.append(f"                set srcintf \"{p['srcintf']}\"")
        lines.append(f"                set dstintf \"{p['dstintf']}\"")
        lines.append(f"                set srcaddr \"{p['srcaddr']}\"")
        lines.append(f"                set dstaddr \"{p['dstaddr']}\"")
        lines.append(f"                set service \"{p['service']}\"")
        lines.append(f"                set action {p['action']}")
        lines.append(f"                set schedule \"{p['schedule']}\"")
        lines.append(f"                set utm-status {p['utm-status']}")
        lines.append(f"                set profile-protocol-options \"{p['profile-protocol-options']}\"")
        lines.append(f"                set ssl-ssh-profile \"{p['ssl-ssh-profile']}\"")
        lines.append(f"                set av-profile \"{p['av-profile']}\"")
        lines.append(f"                set webfilter-profile \"{p['webfilter-profile']}\"")
        lines.append(f"                set dnsfilter-profile \"{p['dnsfilter-profile']}\"")
        lines.append(f"                set application-list \"{p['application-list']}\"")
        lines.append(f"                set logtraffic {p['logtraffic']}")
        lines.append(f"                set nat {p['nat']}")
        lines.append(f"                set ippool {p['ippool']}")
        lines.append("                set poolname \"" + p.get('poolname','') + "\"")
        lines.append('            next')
    lines.append('        end')

    # Fix: remove poolname when nat/ippool disable (post-process)
    out = []
    skip_pool_line = False
    prev_nat = None
    prev_ippool = None
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        if line.strip().startswith('set nat '):
            prev_nat = line.strip().split()[-1]
        if line.strip().startswith('set ippool '):
            prev_ippool = line.strip().split()[-1]
        if line.strip().startswith('set poolname '):
            if prev_nat == 'disable' or prev_ippool == 'disable':
                out.pop()
        i += 1

    lines = out

    # Move cascade
    lines.append('')
    lines.append('        config firewall policy')
    if policies:
        if anchor is not None:
            first_id = policies[0]['id']
            lines.append(f'            move {first_id} before {anchor}')
            prev = first_id
            for p in policies[1:]:
                cur = p['id']
                lines.append(f'            move {cur} before {prev}')
                prev = cur
        else:
            prev = None
            for p in policies:
                cur = p['id']
                if prev is not None:
                    lines.append(f'            move {cur} before {prev}')
                prev = cur
    lines.append('        end')

    lines.append('    next')
    lines.append('end')
    return '\n'.join(lines)

def main():
    args = parse_args()
    addr_rows = []
    if args.addresses_csv:
        addr_rows = load_csv_rows(Path(args.addresses_csv))
    rule_rows = load_csv_rows(Path(args.rules_csv))
    global_overrides = json.loads(args.overrides) if args.overrides else None
    defaults = merge_defaults(global_overrides)
    cli = build_cli(addr_rows, rule_rows, args.policy_id_start, args.move_before, defaults)
    Path(args.out).write_text(cli, encoding='utf-8')
    print(f'OK: wrote {args.out}')

if __name__ == '__main__':
    main()