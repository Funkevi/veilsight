##! Adds the sizes and gaps of the first packets of every connection to conn.log.
##!
##!   spl: signed payload sizes of the first N data packets (+ from originator, - from responder)
##!   spt: milliseconds since the previous data packet of the same connection
##!
##! These are the "packet size and timing" signals the models use; they are
##! visible whether or not the payload is encrypted. new_packet runs for every
##! packet, which is fine for lab captures and PCAP replays. For a busy live
##! sensor, sample connections or move this into a Zeek plugin.

@load base/protocols/conn

module FlowShape;

export {
	## How many data packets per connection to record.
	option max_packets: count = 10;
}

redef record Conn::Info += {
	spl: vector of int &log &optional;
	spt: vector of count &log &optional;
};

redef record connection += {
	fs_spl: vector of int &optional;
	fs_spt: vector of count &optional;
	fs_last: time &optional;
};

event new_packet(c: connection, p: pkt_hdr)
	{
	if ( ! c?$fs_spl )
		{
		c$fs_spl = vector();
		c$fs_spt = vector();
		}

	if ( |c$fs_spl| >= max_packets )
		return;

	local size: int = 0;
	if ( p?$tcp )
		size = p$tcp$dl;
	else if ( p?$udp && p$udp$ulen > 8 )
		size = p$udp$ulen - 8;

	if ( size <= 0 )
		return;  # pure ACKs and empty datagrams carry no signal

	local from_orig = T;
	if ( p?$ip )
		from_orig = p$ip$src == c$id$orig_h;
	else if ( p?$ip6 )
		from_orig = p$ip6$src == c$id$orig_h;

	local gap: count = 0;
	if ( c?$fs_last )
		gap = double_to_count(interval_to_double(network_time() - c$fs_last) * 1000.0);
	c$fs_last = network_time();

	c$fs_spl += from_orig ? size : -size;
	c$fs_spt += gap;
	}

# Conn fills c$conn at priority 5 and writes the log at priority -5.
event connection_state_remove(c: connection) &priority=0
	{
	if ( c?$conn && c?$fs_spl && |c$fs_spl| > 0 )
		{
		c$conn$spl = c$fs_spl;
		c$conn$spt = c$fs_spt;
		}
	}
