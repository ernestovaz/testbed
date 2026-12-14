GETH_IMAGE = "ethereum/client-go@sha256:737481a9112bf727fb90956f008ffc8d2e014cd27e436b2561b1d77815f358b1"
GETH_COMMIT = "8f1cb1550562e2066276b9b815af025758e03926"
GETH_ARGS = ["--dev", "--dev.period", "10", "--datadir", "/tmp/warden-geth", "--http", "--http.addr", "127.0.0.1", "--http.port", "8545", "--http.api", "eth,net,web3", "--http.vhosts", "localhost", "--ipcdisable", "--nodiscover", "--maxpeers", "0", "--discovery.dns", ""]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def inspect_container(obj, image_id, network, mounts, command, entrypoint=...):
    host, config, net = obj["HostConfig"], obj["Config"], obj["NetworkSettings"]
    require(obj["Image"] == image_id, "unexpected image")
    require(host["NetworkMode"] == network, "unexpected network mode")
    require(not host["Privileged"] and not host["PublishAllPorts"] and not host["PortBindings"] and not any((net.get("Ports") or {}).values()), "privilege or published ports")
    require(host["CapDrop"] == ["ALL"] and not host["CapAdd"] and host["SecurityOpt"] == ["no-new-privileges"], "capabilities or security options")
    require(not host["Devices"] and not host.get("DeviceRequests") and not host.get("DeviceCgroupRules"), "devices")
    require(host["PidMode"] == "" and host["IpcMode"] in ("", "private") and host.get("UTSMode", "") == "" and not host.get("VolumesFrom") and not host.get("Links") and not host.get("ExtraHosts"), "shared host namespaces or additional attachments")
    require(not config.get("Volumes"), "image-declared volumes")
    require(config["Cmd"] == command and (entrypoint is ... or config["Entrypoint"] == entrypoint), "unexpected command")
    require(not any(k.lower().endswith("_proxy") and v for k, _, v in (item.partition("=") for item in config["Env"])), "proxy environment")
    actual = {(m["Type"], m.get("Name") if m["Type"] == "volume" else m["Source"], m["Destination"], m["RW"]) for m in obj["Mounts"]}
    require(len(actual) == len(obj["Mounts"]) and actual == set(mounts), f"unexpected mounts: {actual}")
    if network == "none":
        require(set(net["Networks"]) <= {"none"}, "unexpected network attachment")
        require(host["Dns"] == ["127.0.0.1"] and not host["DnsSearch"] and not host["DnsOptions"], "unexpected DNS settings")
    else:
        require(not net["Networks"] and not host["Dns"] and not host["DnsSearch"] and not host["DnsOptions"], "unexpected shared network attachment or DNS settings")


def render_config(text, socket_path):
    listener = "      socket_address:\n        address: 0.0.0.0\n        port_value: 10000"
    upstream = "                address: backend\n                port_value: 8545"
    cluster = "    type: STRICT_DNS"
    require(text.count(listener) == text.count(upstream) == text.count(cluster) == 1, "unexpected Envoy config shape")
    return (text.replace(listener, f"      pipe:\n        path: {socket_path}")
            .replace(upstream, "                address: 127.0.0.1\n                port_value: 8545")
            .replace(cluster, "    type: STATIC"))
