# Install

The agent is a container image, `ghcr.io/busybody-dev/agent`, for 64-bit Intel, AMD and ARM machines running
Linux. One container is one fake host. Run as many as you like, each with its own token.

You need a token from the hub, which is coming soon at [busybody.dev](https://busybody.dev), and outbound HTTPS to it,
directly or [through a proxy](configuration.md#behind-a-proxy). Every setting is in [configuration](configuration.md).

- [Docker](#docker)
- [Docker Compose](#docker-compose)
- [Kubernetes with Helm](#kubernetes-with-helm)
- [Kubernetes without Helm](#kubernetes-without-helm)
- [VM](#vm)
- [Sizing](#sizing)
- [Check that it works](#check-that-it-works)
- [Update](#update)

## Docker

```bash
docker run --detach --name fake-db-01 --restart unless-stopped \
  --read-only --cap-drop ALL --cap-add NET_RAW \
  --publish 22:22 --publish 5432:5432 \
  --env BUSYBODY_TOKEN=<your token> \
  --env BUSYBODY_NAME=fake-db-01 \
  --env BUSYBODY_ADDRESS=<the address of this machine> \
  --env BUSYBODY_DECOYS=ssh:22,tcp:5432 \
  ghcr.io/busybody-dev/agent:latest
```

- **`--publish`** makes a decoy reachable from your network. Add one for each decoy, and `/udp` for a `udp`
  decoy: `--publish 161:161/udp`. If the machine's own SSH server uses port 22, publish another port, such as
  `--publish 2222:22`.
- **`--cap-add NET_RAW`** turns on [packet mode](configuration.md#mode). Leave it out and the decoys still work.
- **`--restart unless-stopped`** starts the agent again after a reboot, and if it ever gets stuck.

To use a [config file](configuration.md#with-a-file), mount it instead of setting the name, address and decoys:
`--volume ./busybody.yaml:/etc/busybody/busybody.yaml:ro`. The agent isn't root, so the file must be readable by
everyone.

### An address of its own

Through published ports, the agent sees only what touches those ports. It doesn't see FIN, NULL and Xmas scans at all,
because Docker doesn't pass them on. To catch every kind of scan, on every port, give the container its own address in
your network, with Docker's macvlan driver:

```bash
docker network create --driver macvlan --opt parent=eth0 \
  --subnet 192.0.2.0/24 --gateway 192.0.2.1 decoys
```

`eth0` is the machine's network card, and the subnet and gateway are those of your network. Then replace
`--publish` and `BUSYBODY_ADDRESS` in the command above with `--network decoys --ip 192.0.2.50`, using an address
that nothing else uses and that your DHCP server doesn't give out. The machine that runs the container can't
reach it at that address, so test it from another one. Many cloud networks and Wi-Fi don't allow macvlan.

`--network host` also catches scans of every port, but only use it on a machine that does nothing else, because every
connection to it becomes a hit. Decoys on ports below 1024 then need `--user 0 --cap-add NET_BIND_SERVICE`.

## Docker Compose

Save this as `compose.yaml`, and put `BUSYBODY_TOKEN=<your token>` in a file named `.env` next to it:

```yaml
services:
  fake-db-01:
    image: ghcr.io/busybody-dev/agent:latest
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    cap_add: [NET_RAW]
    ports:
      - "22:22"
      - "5432:5432"
    environment:
      BUSYBODY_TOKEN: ${BUSYBODY_TOKEN:?put it in .env}
      BUSYBODY_NAME: fake-db-01
      BUSYBODY_ADDRESS: <the address of this machine>
      BUSYBODY_DECOYS: ssh:22,tcp:5432
```

Then start it with `docker compose up --detach`.

## Kubernetes with Helm

Save this as `fake-db-01.yaml`. The agent's settings have the same names as in its [config
file](configuration.md#settings):

```yaml
token: <your token>
decoys:
  - { type: ssh, port: 22 }
  - { type: tcp, port: 5432 }
```

Then install it. This needs Helm 3.8 or newer:

```bash
helm upgrade --install fake-db-01 oci://ghcr.io/busybody-dev/charts/agent \
  --namespace decoys --create-namespace --values fake-db-01.yaml
```

Run the same command again after changing the file. For another fake host, use another name, token and file. The name
of the installation, here `fake-db-01`, is also the agent's name, unless you set `name`.

- **`mode: listener`** is needed in namespaces that enforce the `baseline` or `restricted` Pod Security Standard,
  because they refuse the `NET_RAW` capability. The decoys still work, without [packet
  mode](configuration.md#mode).
- **`service.name`** is the name that the decoys have inside the cluster, such as `postgres-backup`. Pick one that
  attackers would like. Scans of the service's other ports don't reach the agent. Scans of the pod's own address do.
- **`service.type`** set to `LoadBalancer` or `NodePort` makes the decoys reachable from outside the cluster. Also set
  `address` to the address that people outside see.
- **`existingSecret`** keeps the token out of the file. Set it to the name of a secret that has the token in the key
  `token`, and leave out `token`.
- **`image.tag`** chooses the image. The default is the chart's own version. To make sure that you always get the same
  image, add its digest: `<version>@sha256:<digest>`. The [release
  notes](https://github.com/busybody-dev/agent/releases) have the digest of each version's image. The chart then stays
  on that image, so change it with every update.
- **`env`** adds other variables, such as `HTTPS_PROXY` to go [through a proxy](configuration.md#behind-a-proxy).

`helm show values oci://ghcr.io/busybody-dev/charts/agent` lists everything you can set. A wrong or unknown name stops
the installation.

## Kubernetes without Helm

Store the token in a secret:

```bash
kubectl create secret generic fake-db-01 --from-literal=token=<your token>
```

Save this as `fake-db-01.yaml`, and start it with `kubectl apply --filename fake-db-01.yaml`:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: fake-db-01
spec:
  replicas: 1 # One agent is one fake host. For another one, use another name and token.
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app: fake-db-01
  template:
    metadata:
      labels:
        app: fake-db-01
    spec:
      automountServiceAccountToken: false # The agent never talks to Kubernetes.
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
        sysctls: # Lets the agent open ports below 1024 without being root.
          - name: net.ipv4.ip_unprivileged_port_start
            value: "0"
      containers:
        - name: agent
          image: ghcr.io/busybody-dev/agent:latest
          env:
            - name: BUSYBODY_TOKEN
              valueFrom:
                secretKeyRef:
                  name: fake-db-01
                  key: token
            - name: BUSYBODY_NAME
              value: fake-db-01
            - name: BUSYBODY_DECOYS
              value: ssh:22,tcp:5432
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
              add: [NET_RAW] # For packet mode.
          livenessProbe:
            exec:
              command: [busybody-agent, healthcheck]
            periodSeconds: 30
            timeoutSeconds: 10
---
apiVersion: v1
kind: Service
metadata:
  name: fake-db-01
spec:
  selector:
    app: fake-db-01
  ports:
    - name: ssh
      port: 22
    - name: postgres
      port: 5432
```

- **`NET_RAW`:** namespaces that enforce the `baseline` or `restricted` Pod Security Standard refuse a pod that
  adds it. Remove the `add` line there. The decoys still work, without packet mode.
- **The service** gives the decoys a name inside the cluster, such as `fake-db-01.default.svc`. Scans of its
  other ports don't reach the agent. Scans of the pod's own address do. For a `udp` decoy, add `protocol: UDP`
  to its port.
- **From outside the cluster,** set the service's `type` to `LoadBalancer` or `NodePort`, and its
  `externalTrafficPolicy` to `Local`. Without that, Kubernetes can replace the attacker's address with a node's.
  Also set `BUSYBODY_ADDRESS` to the address that people outside see.
- **Don't add probes on the decoy ports,** such as a `tcpSocket` probe. Every one would be reported as a hit.

## VM

In a VM of its own, the agent has its own address and catches every kind of scan, on every port. Any Linux VM that does
nothing else works: run the agent there [with Docker](#docker) and [`--network host`](#an-address-of-its-own). We
recommend Flatcar, because it's available on all major cloud providers and hypervisors, and leaves attackers little to
attack. On AWS, [Bottlerocket](https://bottlerocket.dev) is also a good choice if you already run containers with ECS or
EKS. The example below is only for Flatcar.

[Flatcar](https://www.flatcar.org) is a small Linux system that only runs containers, and updates itself. Save this as
`fake-db-01.bu`:

```yaml
variant: flatcar
version: 1.0.0
storage:
  files:
    - path: /etc/busybody/agent.env
      mode: 0600
      contents:
        inline: |
          BUSYBODY_TOKEN=<your token>
          BUSYBODY_NAME=fake-db-01
          BUSYBODY_DECOYS=ssh:22,tcp:5432
    - path: /etc/sysctl.d/busybody.conf # Lets the agent open ports below 1024 without being root.
      contents:
        inline: net.ipv4.ip_unprivileged_port_start=0
systemd:
  units:
    - name: sshd.socket # No SSH server, because the decoy uses its port.
      mask: true
    - name: getty@.service # No login on the VM's screen. Some platforms wouldn't even ask for a password.
      mask: true
    - name: serial-getty@.service # And none on its serial console.
      mask: true
    - name: busybody-agent.service
      enabled: true
      contents: |
        [Unit]
        Requires=docker.service
        Wants=network-online.target
        After=docker.service network-online.target

        [Service]
        TimeoutStartSec=0
        ExecStartPre=-/usr/bin/timeout 300 /usr/bin/docker pull --quiet ghcr.io/busybody-dev/agent:latest
        ExecStart=/usr/bin/docker run --rm --network host \
          --read-only --cap-drop ALL --cap-add NET_RAW \
          --env-file /etc/busybody/agent.env \
          ghcr.io/busybody-dev/agent:latest
        Restart=always
        RestartSec=5
        # Shows the log on the screen and the serial console, which leave out anything below "notice".
        StandardOutput=kmsg
        SyslogLevel=notice

        [Install]
        WantedBy=multi-user.target
```

Flatcar needs it in another format, so convert it with Butane, a tool from the CoreOS project. The file has your token in
it, so `--network none` keeps the tool off the network:

```bash
docker run --rm --interactive --network none quay.io/coreos/butane:release --strict \
  < fake-db-01.bu > fake-db-01.ign
```

Then create a Flatcar VM, with the content of `fake-db-01.ign` as its user data. [Flatcar's
docs](https://www.flatcar.org/docs/latest/deploy/) say how to do that on each platform.

- **To change a setting,** change the file, convert it and create the VM again. Flatcar only reads it the first time the
  VM starts.
- **To see the log,** open the VM's screen or serial console on your platform. That only shows it: logging in is turned
  off, there and over SSH.
- **The firewall** of your platform has to let every port through to the VM. The agent can't see a scan that it stops.
- **`BUSYBODY_ADDRESS`** is only needed if others reach the VM at another address than its own, such as a public address
  in a cloud.
- **The token** is in the user data, so anyone who can see that on your platform can read it. Most platforms have a way to
  keep secrets out of it.

## Sizing

The agent is a small, stateless service. You can stop, move or replace it at any time, and it needs very little:

- **CPU:** a tenth of a core is generally enough. In Docker, that's `--cpus 0.1`.
- **Memory:** about 10 MiB until something touches a decoy. A limit of 256 MiB, or `--memory 256m`, is enough for up
  to four decoys. Add 32 MiB for each one after that.
- **Disk:** only the image, which is less than 20 MB. The agent never writes to disk, so it needs no volume. Hits that
  are still waiting for the hub are only in memory, so a restart can lose those.

With Helm, set the CPU and memory in `resources`. A Flatcar VM also has to run Flatcar itself: 1 core and 1 GB of memory
are enough for both.

## Check that it works

The log says which decoys are listening, whether packet mode is on, and what's wrong if the agent can't reach
the hub:

```bash
docker logs fake-db-01
kubectl logs deployment/fake-db-01
```

With Helm, add `--namespace decoys` to the last one.

Then touch a decoy **from another device on your network**, as a real attacker would, not from the machine that runs the
agent. The hits appear in the hub within a few seconds. To try a login:

```bash
ssh test@<its address>
```

When it asks for a password, type a made-up one. The decoy refuses it, and reports it as a hit. If you have SSH keys, you
also get a hit for each of those: `ssh` offers your public keys first, and asks for a password only once they're refused.

To try a scan, which needs packet mode:

```bash
sudo nmap -Pn -sS -p 22 <its address>
```

A test from the machine itself can mislead you. With Docker's default network, a login through `localhost` shows
Docker's internal address as the source. A scan of `localhost` never reaches the agent, and one of the machine's own
address may not either.

## Update

Each release has a version, such as `2026.1225.93045`, and `latest` is the newest. What changed is in the
[release notes](https://github.com/busybody-dev/agent/releases). To choose when to update, use a version instead of
`latest`.

- **Docker:** run `docker pull ghcr.io/busybody-dev/agent:latest`, remove the container with
  `docker rm --force fake-db-01`, and run it again.
- **Docker Compose:** run `docker compose pull`, then `docker compose up --detach`.
- **Flatcar VM:** restart the VM. It gets the newest version every time it starts, and Flatcar also restarts it after
  updating itself.
- **Helm:** run the same `helm upgrade` command again. It installs the newest version. To choose one, add `--version`.
- **Kubernetes without Helm:** with `latest`, run `kubectl rollout restart deployment/fake-db-01`. With a version, change it in
  the file and apply it again.

Hits that are still waiting for an unreachable hub are lost when the agent restarts.
