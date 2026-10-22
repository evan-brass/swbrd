#!/usr/bin/env -S deno run --unstable-cron --allow-run=nft,rrdtool
// Samples the per-protocol counters in nft's `inet turn_stats` table (see
// packaging/swbrd-turnserver/files/etc/nftables.d/40-swbrd-turn-stats.nft) into an RRD once a
// minute.  scripts/stats-graph.sh draws it.
//
// The counter names describe the `turnserver` TUN device, not the relay: rx_* is what the relay
// wrote into the TUN (traffic going out to peers), tx_* is what the kernel routed into it
// (traffic coming in from peers).
//
// DERIVE with a minimum of 0 rather than COUNTER: reloading the nft table resets the counters
// to zero, which COUNTER would read as a 32-bit wrap and record as a multi-gigabyte spike.
// DERIVE just drops the negative sample as unknown.
//
// rrdtool create /var/turn_stats.rrd --step 1m \
// DS:rx_stun_bytes:DERIVE:10m:0:U \
// DS:rx_stun_packets:DERIVE:10m:0:U \
// DS:rx_dtls_bytes:DERIVE:10m:0:U \
// DS:rx_dtls_packets:DERIVE:10m:0:U \
// DS:rx_srtp_bytes:DERIVE:10m:0:U \
// DS:rx_srtp_packets:DERIVE:10m:0:U \
// DS:rx_unknown_bytes:DERIVE:10m:0:U \
// DS:rx_unknown_packets:DERIVE:10m:0:U \
// DS:tx_stun_bytes:DERIVE:10m:0:U \
// DS:tx_stun_packets:DERIVE:10m:0:U \
// DS:tx_dtls_bytes:DERIVE:10m:0:U \
// DS:tx_dtls_packets:DERIVE:10m:0:U \
// DS:tx_srtp_bytes:DERIVE:10m:0:U \
// DS:tx_srtp_packets:DERIVE:10m:0:U \
// DS:tx_unknown_bytes:DERIVE:10m:0:U \
// DS:tx_unknown_packets:DERIVE:10m:0:U \
// RRA:AVERAGE:0.5:5m:7d \
// RRA:AVERAGE:0.5:1h:2M

const RRD = '/var/turn_stats.rrd';
const DIRECTIONS = ['rx', 'tx'];
const PROTOCOLS = ['stun', 'dtls', 'srtp', 'unknown'];

const decoder = new TextDecoder('UTF-8');
const decoder_lossy = new TextDecoder('UTF-8', { fatal: false });

async function exec(program, ...args) {
	const { success, code, stdout, stderr } = await Deno.spawnAndWait(program, { args });
	if (!success) {
		const cause = decoder_lossy.decode(stderr);
		throw new Error(`Running ${program} failed with ${code}`, { cause });
	}
	return stdout;
}

async function gather_stats() {
	const json = await exec('nft', '-j', 'list', 'counters', 'inet', 'turn_stats').then(v => decoder.decode(v));
	const { nftables } = JSON.parse(json);
	const counters = new Map(
		nftables.filter(e => 'counter' in e).map(({ counter }) => [counter.name, counter]),
	);

	// Name every DS in --template so the update never depends on the order nft lists counters in.
	const template = [];
	const values = [];
	for (const dir of DIRECTIONS) {
		for (const proto of PROTOCOLS) {
			const name = `${dir}_${proto}`;
			const counter = counters.get(name);
			if (!counter) throw new Error(`nft table inet turn_stats has no counter ${name}`);
			template.push(`${name}_bytes`, `${name}_packets`);
			values.push(counter.bytes, counter.packets);
		}
	}

	await exec('rrdtool', 'update', RRD, '--template', template.join(':'), 'N:' + values.join(':'));
}

async function tick() {
	try {
		await gather_stats();
	} catch (e) {
		console.error(e, e.cause ?? '');
	}
}

Deno.cron('Collect Server Statistics', { minute: { every: 1 } }, tick);
tick();
