use r2o_core::plan::EmitKind;
use r2o_datapath::engine::WirePacket;
use r2o_datapath::scheduler::{FlowTicket, ScheduledOwner, ScheduledPop, ScheduledQueue};
use std::time::{Duration, Instant};

fn tcp_packet(reverse: bool, flags: u8) -> Vec<u8> {
    let mut packet = vec![0; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&40_u16.to_be_bytes());
    packet[9] = 6;
    let (source, destination, source_port, destination_port): (_, _, u16, u16) = if reverse {
        ([198, 51, 100, 20], [192, 0, 2, 10], 443, 41000)
    } else {
        ([192, 0, 2, 10], [198, 51, 100, 20], 41000, 443)
    };
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet[20..22].copy_from_slice(&source_port.to_be_bytes());
    packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = flags;
    packet
}

fn emission(byte: u8) -> WirePacket {
    WirePacket {
        packet: vec![byte],
        kind: EmitKind::Payload,
        delay_us: 0,
    }
}

fn schedule(queue: &mut ScheduledQueue, ticket: FlowTicket, due: Instant, byte: u8) {
    queue.push_reserved(ticket, due, emission(byte)).unwrap();
}

#[test]
fn scheduled_packets_are_due_ordered_and_stable_for_equal_deadlines() {
    let now = Instant::now();
    let flow = tcp_packet(false, 0x18);
    let mut queue = ScheduledQueue::with_capacity(4).unwrap();
    let ticket = queue.reserve(&flow, 3).unwrap();
    schedule(&mut queue, ticket, now + Duration::from_millis(20), 3);
    schedule(&mut queue, ticket, now + Duration::from_millis(10), 1);
    schedule(&mut queue, ticket, now + Duration::from_millis(10), 2);

    assert_eq!(queue.pop_due(now + Duration::from_millis(9)), None);
    assert_eq!(
        queue
            .pop_due(now + Duration::from_millis(10))
            .unwrap()
            .0
            .packet,
        [1]
    );
    assert_eq!(
        queue
            .pop_due(now + Duration::from_millis(10))
            .unwrap()
            .0
            .packet,
        [2]
    );
    assert_eq!(
        queue
            .pop_due(now + Duration::from_millis(20))
            .unwrap()
            .0
            .packet,
        [3]
    );
}

#[test]
fn execution_ticket_stays_pending_until_its_last_scheduled_packet_is_sent() {
    let now = Instant::now();
    let flow = tcp_packet(false, 0x18);
    let mut queue = ScheduledQueue::with_capacity(2).unwrap();
    let ticket = queue.reserve(&flow, 2).unwrap();

    assert!(queue.has_pending(ticket));
    schedule(&mut queue, ticket, now, 1);
    schedule(&mut queue, ticket, now, 2);
    assert!(queue.has_pending(ticket));
    assert_eq!(queue.pop_due(now).unwrap().0.packet, [1]);
    assert!(queue.has_pending(ticket));
    assert_eq!(queue.pop_due(now).unwrap().0.packet, [2]);
    assert!(!queue.has_pending(ticket));
}

#[test]
fn queue_capacity_refuses_a_whole_batch_before_any_emission_is_added() {
    let now = Instant::now();
    let flow = tcp_packet(false, 0x18);
    let mut queue = ScheduledQueue::with_capacity(1).unwrap();

    assert!(queue.reserve(&flow, 2).is_none());
    assert_eq!(queue.len(), 0);
    let pending = queue.reserve(&flow, 1).unwrap();
    assert!(queue.reserve(&flow, 1).is_none());
    queue.cancel(pending);
    let ticket = queue.reserve(&flow, 1).unwrap();
    schedule(&mut queue, ticket, now, 1);
    assert_eq!(queue.len(), 1);
    assert!(queue.reserve(&flow, 1).is_none());
}

#[test]
fn a_reset_invalidates_a_batch_reserved_but_not_yet_inserted() {
    let now = Instant::now();
    let flow = tcp_packet(false, 0x18);
    let mut queue = ScheduledQueue::with_capacity(2).unwrap();
    let ticket = queue.reserve(&flow, 1).unwrap();

    queue.observe(&tcp_packet(true, 0x14), now);
    assert!(queue.push_reserved(ticket, now, emission(1)).is_err());
    assert_eq!(queue.len(), 0);
}

#[test]
fn an_expired_reservation_releases_its_reserved_capacity() {
    let flow = tcp_packet(false, 0x18);
    let mut queue = ScheduledQueue::with_capacity(1).unwrap();
    let ticket = queue.reserve(&flow, 1).unwrap();

    assert_eq!(
        queue.pop_due(Instant::now() + Duration::from_secs(121)),
        None
    );
    assert!(
        queue
            .push_reserved(ticket, Instant::now(), emission(1))
            .is_err()
    );
    assert!(queue.reserve(&flow, 1).is_some());
}

#[test]
fn rst_and_reused_syn_cancel_old_flow_emissions() {
    let now = Instant::now();
    let flow = tcp_packet(false, 0x18);
    let mut queue = ScheduledQueue::with_capacity(4).unwrap();
    let ticket = queue.reserve(&flow, 2).unwrap();
    schedule(&mut queue, ticket, now + Duration::from_secs(1), 1);
    schedule(&mut queue, ticket, now + Duration::from_secs(2), 2);

    queue.observe(&tcp_packet(true, 0x14), now);
    assert_eq!(queue.pop_due(now + Duration::from_secs(3)), None);

    let ticket = queue.reserve(&flow, 1).unwrap();
    schedule(&mut queue, ticket, now + Duration::from_secs(1), 3);
    queue.observe(&tcp_packet(false, 0x02), now + Duration::from_millis(1));
    assert_eq!(queue.pop_due(now + Duration::from_secs(3)), None);
}

#[test]
fn a_fin_cancels_its_direction_and_the_reverse_fin_closes_the_flow() {
    let now = Instant::now();
    let forward = tcp_packet(false, 0x18);
    let reverse = tcp_packet(true, 0x18);
    let mut queue = ScheduledQueue::with_capacity(4).unwrap();
    let forward_ticket = queue.reserve(&forward, 1).unwrap();
    schedule(&mut queue, forward_ticket, now + Duration::from_secs(1), 1);
    let reverse_ticket = queue.reserve(&reverse, 1).unwrap();
    schedule(&mut queue, reverse_ticket, now + Duration::from_secs(1), 2);

    queue.observe(&tcp_packet(false, 0x11), now);
    assert_eq!(queue.len(), 1);
    assert_eq!(
        queue
            .pop_due(now + Duration::from_secs(1))
            .unwrap()
            .0
            .packet,
        [2]
    );

    assert!(queue.reserve(&forward, 1).is_none());
    let ticket = queue.reserve(&reverse, 1).unwrap();
    schedule(&mut queue, ticket, now + Duration::from_secs(2), 3);
    let ticket = queue.reserve(&reverse, 1).unwrap();
    schedule(&mut queue, ticket, now + Duration::from_secs(2), 4);
    queue.observe(&tcp_packet(true, 0x11), now + Duration::from_millis(1));
    assert_eq!(queue.pop_due(now + Duration::from_secs(3)), None);
}

#[test]
fn a_fin_invalidates_only_uninserted_packets_in_its_direction() {
    let now = Instant::now();
    let forward = tcp_packet(false, 0x18);
    let reverse = tcp_packet(true, 0x18);
    let mut queue = ScheduledQueue::with_capacity(2).unwrap();
    let forward_ticket = queue.reserve(&forward, 1).unwrap();
    let reverse_ticket = queue.reserve(&reverse, 1).unwrap();

    queue.observe(&tcp_packet(false, 0x11), now);

    assert!(
        queue
            .push_reserved(forward_ticket, now, emission(1))
            .is_err()
    );
    assert!(
        queue
            .push_reserved(reverse_ticket, now, emission(2))
            .is_ok()
    );
    assert_eq!(queue.pop_due(now).unwrap().0.packet, [2]);
}

#[test]
fn idle_flow_emissions_expire_at_the_runtime_session_limit() {
    let now = Instant::now();
    let flow = tcp_packet(false, 0x18);
    let mut queue = ScheduledQueue::with_capacity(2).unwrap();
    let ticket = queue.reserve(&flow, 1).unwrap();
    schedule(&mut queue, ticket, now + Duration::from_secs(180), 1);

    assert_eq!(queue.pop_due(now + Duration::from_secs(119)), None);
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.pop_due(now + Duration::from_secs(121)), None);
    assert_eq!(queue.len(), 0);
}

#[test]
fn expiring_one_flow_preserves_refreshed_tickets_and_unbound_packets() {
    let start = Instant::now();
    let due = start + Duration::from_secs(200);
    let mut queue = ScheduledQueue::with_capacity(6).unwrap();
    let idle = tcp_packet(false, 0x18);
    let mut active = idle.clone();
    active[20..22].copy_from_slice(&41_001_u16.to_be_bytes());
    let idle_ticket = queue.reserve(&idle, 2).unwrap();
    let active_ticket = queue.reserve(&active, 2).unwrap();
    schedule(&mut queue, idle_ticket, due, 1);
    queue.push_raw(due, emission(2)).unwrap();
    schedule(&mut queue, active_ticket, due, 3);
    queue.push_owned(due, emission(4), 42).unwrap();
    queue.observe(&active, start + Duration::from_secs(90));

    assert!(matches!(
        queue.pop_due_ex(start + Duration::from_secs(121), 64),
        ScheduledPop::Empty
    ));
    assert!(!queue.has_pending(idle_ticket));
    assert!(queue.has_pending(active_ticket));
    for (byte, expected_owner) in [
        (2, ScheduledOwner::Raw),
        (3, ScheduledOwner::Flow(active_ticket)),
        (4, ScheduledOwner::Owned(42)),
    ] {
        let ScheduledPop::Emitted { packet, owner } = queue.pop_due_ex(due, 64) else {
            panic!("пакет с действующим сроком должен быть извлечён");
        };
        assert_eq!(packet.packet, [byte]);
        assert_eq!(owner, expected_owner);
    }
    assert!(queue.has_pending(active_ticket));
    assert!(matches!(
        queue.pop_due_ex(start + Duration::from_secs(210), 64),
        ScheduledPop::Empty
    ));
    assert!(!queue.has_pending(active_ticket));
}

#[test]
fn each_consumer_observes_cancellations_without_scanning_after_normal_sends() {
    let start = Instant::now();
    let flow = tcp_packet(false, 0x18);
    let mut queue = ScheduledQueue::with_capacity(2).unwrap();
    let mut applied = 0;
    let mut udp = 0;

    let sent = queue.reserve(&flow, 1).unwrap();
    schedule(&mut queue, sent, start, 1);
    assert_eq!(queue.pop_due(start).unwrap().1, sent);
    queue.cancel(sent);
    assert!(!queue.cancellations_changed(&mut applied));

    let reserved = queue.reserve(&flow, 1).unwrap();
    queue.cancel(reserved);
    assert!(queue.cancellations_changed(&mut applied));
    assert!(!queue.cancellations_changed(&mut applied));
    assert!(queue.cancellations_changed(&mut udp));

    let queued = queue.reserve(&flow, 1).unwrap();
    schedule(&mut queue, queued, start + Duration::from_secs(2), 2);
    queue.observe(&tcp_packet(true, 0x14), start);
    assert!(queue.cancellations_changed(&mut udp));
    assert!(queue.cancellations_changed(&mut applied));
    assert!(!queue.has_pending(queued));

    let expiring = queue.reserve(&flow, 1).unwrap();
    schedule(&mut queue, expiring, start + Duration::from_secs(150), 3);
    assert!(queue.pop_due(start + Duration::from_secs(121)).is_none());
    assert!(!queue.has_pending(expiring));
    assert!(queue.cancellations_changed(&mut applied));
    assert!(queue.cancellations_changed(&mut udp));
}

#[test]
fn a_reused_slot_rejects_stale_tickets_and_tickets_from_another_queue() {
    let now = Instant::now();
    let flow = tcp_packet(false, 0x18);
    let mut queue = ScheduledQueue::with_capacity(1).unwrap();
    let mut other = ScheduledQueue::with_capacity(1).unwrap();
    let stale = queue.reserve(&flow, 1).unwrap();
    let foreign = other.reserve(&flow, 1).unwrap();
    assert!(!queue.has_pending(foreign));
    assert!(queue.push_reserved(foreign, now, emission(0)).is_err());
    queue.cancel(foreign);
    assert!(queue.has_pending(stale));

    schedule(&mut queue, stale, now, 1);
    assert!(matches!(queue.pop_due_ex(now, 0), ScheduledPop::Dropped));
    let next = queue.reserve(&flow, 1).unwrap();
    assert!(!queue.has_pending(stale));
    assert!(queue.push_reserved(stale, now, emission(2)).is_err());
    queue.cancel(stale);
    assert!(queue.has_pending(next));
    schedule(&mut queue, next, now, 3);
    assert_eq!(queue.pop_due(now).unwrap().0.packet, [3]);
}

#[test]
fn raw_and_owned_packets_leave_space_for_outstanding_reservations() {
    let now = Instant::now();
    let mut queue = ScheduledQueue::with_capacity(2).unwrap();
    let ticket = queue.reserve(&tcp_packet(false, 0x18), 1).unwrap();
    queue.push_raw(now, emission(1)).unwrap();
    assert!(queue.push_owned(now, emission(2), 42).is_err());
    schedule(&mut queue, ticket, now, 3);
    assert_eq!(queue.len(), 2);
}
