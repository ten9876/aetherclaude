#!/usr/bin/env python3
"""Replace the agent's GitHub HTTPS sets in a single nft transaction."""
import ipaddress
import json
import subprocess
import urllib.request


def rules(meta):
    networks = {4: set(), 6: set()}
    for service in ('api', 'git', 'web'):
        if not meta[service]:
            raise ValueError(f'empty GitHub {service} ranges')
        for cidr in meta[service]:
            network = ipaddress.ip_network(cidr)
            minimum = 16 if network.version == 4 else 28
            if not network.is_global or network.prefixlen < minimum:
                raise ValueError(f'unexpected GitHub range {network}')
            networks[network.version].add(network)
    commands = []
    for version, ranges in networks.items():
        if not ranges:
            raise ValueError(f'missing IPv{version} ranges')
        name = f'inet aetherclaude github{version}'
        elements = ', '.join(map(str, ipaddress.collapse_addresses(ranges)))
        commands.extend([f'flush set {name}', f'add element {name} {{ {elements} }}'])
    return '\n'.join(commands) + '\n'


if __name__ == '__main__':
    with urllib.request.urlopen('https://api.github.com/meta', timeout=15) as response:
        transaction = rules(json.load(response))
    subprocess.run(['/usr/bin/nft', '-f', '-'], input=transaction, text=True, check=True)
