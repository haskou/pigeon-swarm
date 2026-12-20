// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of the notify wire (ADR 0036 rules 2 to 5): the lengths the
//! protocol ids fix, the closed sets of the status and the frames, and the
//! order that allows one client byte per node frame.

use super::*;
use crate::mailbox_id::MailboxId;

const PROOF: [u8; 64] = [0x33; 64];

fn mailbox_subscribe() -> MailboxNotifySubscribe {
    MailboxNotifySubscribe {
        mailbox_id: MailboxId::new([0x11; 32]),
        auth_proof: PROOF,
    }
}

fn intro_subscribe() -> IntroNotifySubscribe {
    IntroNotifySubscribe {
        account_id: [0x22; 32],
        device_id: 0x7f,
        auth_proof: PROOF,
    }
}

mod subscribe {
    use super::*;

    #[test]
    fn the_protocol_id_fixes_the_length_96_or_97() {
        assert_eq!(NotifyKind::Mailbox.subscribe_bytes(), 96);
        assert_eq!(NotifyKind::Intro.subscribe_bytes(), 97);
        assert_eq!(MAILBOX_NOTIFY_SUBSCRIBE_BYTES, 96);
        assert_eq!(INTRO_NOTIFY_SUBSCRIBE_BYTES, 97);
    }

    #[test]
    fn the_protocol_names_are_the_two_ids_of_the_adr_and_no_other() {
        assert_eq!(
            NotifyKind::from_protocol_name("/pigeon/mailbox-notify/1"),
            Some(NotifyKind::Mailbox)
        );
        assert_eq!(
            NotifyKind::from_protocol_name("/pigeon/intro-notify/1"),
            Some(NotifyKind::Intro)
        );
        for other in [
            "/pigeon/mailbox-notify/2",
            "/pigeon/intro-notify/2",
            "/pigeon/mailbox/1",
            "/pigeon/mailbox-notify/1 ",
            "",
        ] {
            assert_eq!(NotifyKind::from_protocol_name(other), None, "{other:?}");
        }
        for kind in NotifyKind::ALL {
            assert_eq!(
                NotifyKind::from_protocol_name(kind.protocol_name()),
                Some(kind)
            );
        }
    }

    #[test]
    fn a_mailbox_subscribe_is_the_id_then_the_proof_and_round_trips() {
        let bytes = mailbox_subscribe().encode();
        assert_eq!(bytes[..32], [0x11; 32]);
        assert_eq!(bytes[32..], PROOF);
        assert_eq!(
            MailboxNotifySubscribe::decode(&bytes),
            Ok(mailbox_subscribe())
        );
    }

    #[test]
    fn an_intro_subscribe_is_the_account_the_device_byte_then_the_proof() {
        let bytes = intro_subscribe().encode();
        assert_eq!(bytes[..32], [0x22; 32]);
        assert_eq!(bytes[32], 0x7f);
        assert_eq!(bytes[33..], PROOF);
        assert_eq!(IntroNotifySubscribe::decode(&bytes), Ok(intro_subscribe()));
    }

    #[test]
    fn any_device_byte_is_a_valid_intro_subscribe_so_the_node_answers_it_like_a_bad_proof() {
        for device_id in [0, 1, 127, 128, 255] {
            let subscribe = IntroNotifySubscribe {
                device_id,
                ..intro_subscribe()
            };
            let bytes = subscribe.encode();
            assert_eq!(IntroNotifySubscribe::decode(&bytes), Ok(subscribe));
            assert_eq!(bytes.len(), 97);
        }
    }

    #[test]
    fn a_subscribe_one_byte_short_or_long_is_refused_under_each_protocol_id() {
        for kind in NotifyKind::ALL {
            let expected = kind.subscribe_bytes();
            for len in [0, 1, expected - 1, expected + 1, 2 * expected] {
                assert_eq!(
                    NotifySubscribe::decode(kind, &vec![0x5a; len]),
                    Err(NotifyWireError::SubscribeLength { expected, len }),
                    "{kind:?} {len}"
                );
            }
        }
    }

    #[test]
    fn the_length_comes_from_the_kind_never_from_the_bytes() {
        let mailbox = mailbox_subscribe().encode();
        let intro = intro_subscribe().encode();
        assert!(NotifySubscribe::decode(NotifyKind::Intro, &mailbox).is_err());
        assert!(NotifySubscribe::decode(NotifyKind::Mailbox, &intro).is_err());
        let decoded = NotifySubscribe::decode(NotifyKind::Mailbox, &mailbox).unwrap();
        assert_eq!(decoded.kind(), NotifyKind::Mailbox);
        assert_eq!(decoded.encode(), mailbox);
        let decoded = NotifySubscribe::decode(NotifyKind::Intro, &intro).unwrap();
        assert_eq!(decoded.kind(), NotifyKind::Intro);
        assert_eq!(decoded.encode(), intro);
    }

    #[test]
    fn debug_names_the_device_and_no_proof_and_no_account() {
        let mailbox = format!("{:?}", mailbox_subscribe());
        let intro = format!("{:?}", intro_subscribe());
        assert!(mailbox.starts_with("MailboxNotifySubscribe"), "{mailbox}");
        assert!(mailbox.contains("mailbox_id"), "{mailbox}");
        assert!(!mailbox.contains("auth_proof"), "{mailbox}");
        assert!(intro.starts_with("IntroNotifySubscribe"), "{intro}");
        assert!(intro.contains("device_id: 127"), "{intro}");
        assert!(
            !intro.contains("auth_proof") && !intro.contains("account_id"),
            "{intro}"
        );
    }
}

mod bytes {
    use super::*;

    #[test]
    fn the_status_is_one_of_three_bytes() {
        let accepted = (0..=u8::MAX).filter(|byte| SubscribeStatus::from_byte(*byte).is_ok());
        assert_eq!(accepted.collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!(SubscribeStatus::from_byte(0), Ok(SubscribeStatus::Accepted));
        assert_eq!(SubscribeStatus::from_byte(1), Ok(SubscribeStatus::Denied));
        assert_eq!(
            SubscribeStatus::from_byte(2),
            Ok(SubscribeStatus::NoCapacity)
        );
        assert_eq!(
            SubscribeStatus::from_byte(3),
            Err(NotifyWireError::NotAStatus(3))
        );
        for status in [
            SubscribeStatus::Accepted,
            SubscribeStatus::Denied,
            SubscribeStatus::NoCapacity,
        ] {
            assert_eq!(SubscribeStatus::from_byte(status.to_byte()), Ok(status));
        }
    }

    #[test]
    fn a_node_frame_is_a_heartbeat_or_a_notice_and_nothing_else() {
        let accepted = (0..=u8::MAX).filter(|byte| NodeFrame::from_byte(*byte).is_ok());
        assert_eq!(accepted.collect::<Vec<_>>(), [0, 1]);
        assert_eq!(NodeFrame::Heartbeat.to_byte(), 0x00);
        assert_eq!(NodeFrame::Notice.to_byte(), 0x01);
        assert_eq!(NodeFrame::from_byte(0), Ok(NodeFrame::Heartbeat));
        assert_eq!(NodeFrame::from_byte(1), Ok(NodeFrame::Notice));
        assert_eq!(
            NodeFrame::from_byte(2),
            Err(NotifyWireError::NotANodeFrame(2))
        );
    }

    #[test]
    fn a_client_frame_is_the_zero_byte_and_nothing_else() {
        let accepted = (0..=u8::MAX).filter(|byte| ClientFrame::from_byte(*byte).is_ok());
        assert_eq!(accepted.collect::<Vec<_>>(), [0]);
        assert_eq!(CLIENT_ALIVE_BYTE, 0x00);
        assert_eq!(
            ClientFrame::from_byte(1),
            Err(NotifyWireError::NotAClientFrame(1))
        );
    }

    #[test]
    fn the_protocol_values_are_the_numbers_of_the_adr() {
        assert_eq!(HEARTBEAT_SECONDS, 30);
        assert_eq!(ANSWER_SECONDS, 60);
        assert_eq!(MAX_NOTIFY_STREAMS_PER_CONNECTION, 1);
        assert_eq!(MAILBOX_NOTIFY_PROTOCOL_NAME, "/pigeon/mailbox-notify/1");
        assert_eq!(INTRO_NOTIFY_PROTOCOL_NAME, "/pigeon/intro-notify/1");
    }

    #[test]
    fn the_notify_version_is_the_last_segment_of_both_protocol_ids() {
        for id in [MAILBOX_NOTIFY_PROTOCOL_NAME, INTRO_NOTIFY_PROTOCOL_NAME] {
            let last = id.rsplit('/').next();
            assert_eq!(last, Some(NOTIFY_PROTOCOL_VERSION.to_string().as_str()));
        }
        assert_eq!(NOTIFY_PROTOCOL_VERSION, 1);
    }
}

mod node_order {
    use super::*;

    fn accepted() -> NodeExchange {
        let mut exchange = NodeExchange::new();
        assert_eq!(exchange.send_status(SubscribeStatus::Accepted), Ok(0x00));
        exchange
    }

    #[test]
    fn the_status_counts_as_the_first_frame_and_waits_for_its_answer() {
        let mut exchange = accepted();
        assert!(exchange.awaits_answer());
        assert!(!exchange.may_write_frame());
        assert_eq!(
            exchange.send_frame(NodeFrame::Notice),
            Err(NotifyWireError::FrameBeforeAnswer)
        );
    }

    #[test]
    fn one_answer_per_frame_lets_the_next_frame_go() {
        let mut exchange = accepted();
        assert_eq!(exchange.read_client_byte(0x00), Ok(ClientFrame::Alive));
        assert!(exchange.may_write_frame());
        assert!(!exchange.awaits_answer());
        assert_eq!(exchange.send_frame(NodeFrame::Notice), Ok(0x01));
        assert!(!exchange.may_write_frame());
        assert_eq!(exchange.read_client_byte(0x00), Ok(ClientFrame::Alive));
        assert_eq!(exchange.send_frame(NodeFrame::Heartbeat), Ok(0x00));
    }

    #[test]
    fn a_second_client_byte_for_one_frame_ends_the_stream() {
        let mut exchange = accepted();
        assert!(exchange.read_client_byte(0x00).is_ok());
        assert_eq!(
            exchange.read_client_byte(0x00),
            Err(NotifyWireError::UnansweredClientByte)
        );
        assert_eq!(
            exchange.send_frame(NodeFrame::Notice),
            Err(NotifyWireError::Ended)
        );
    }

    #[test]
    fn a_client_byte_before_the_status_ends_the_stream() {
        let mut exchange = NodeExchange::new();
        assert_eq!(
            exchange.read_client_byte(0x00),
            Err(NotifyWireError::UnansweredClientByte)
        );
        assert_eq!(
            exchange.send_status(SubscribeStatus::Accepted),
            Err(NotifyWireError::StatusOutOfOrder)
        );
    }

    #[test]
    fn a_client_byte_other_than_zero_ends_the_stream() {
        for byte in 1..=u8::MAX {
            let mut exchange = accepted();
            assert_eq!(
                exchange.read_client_byte(byte),
                Err(NotifyWireError::NotAClientFrame(byte))
            );
            assert!(!exchange.may_write_frame());
            assert_eq!(exchange.read_client_byte(0x00), Err(NotifyWireError::Ended));
        }
    }

    #[test]
    fn no_frame_goes_before_the_status() {
        let mut exchange = NodeExchange::new();
        assert_eq!(
            exchange.send_frame(NodeFrame::Heartbeat),
            Err(NotifyWireError::StatusOutOfOrder)
        );
    }

    #[test]
    fn the_stream_is_open_between_the_status_and_the_end_only() {
        let mut exchange = NodeExchange::new();
        assert_eq!(
            exchange.check_open(),
            Err(NotifyWireError::StatusOutOfOrder)
        );
        exchange.send_status(SubscribeStatus::Accepted).unwrap();
        assert_eq!(exchange.check_open(), Ok(()));
        exchange.read_client_byte(0x00).unwrap();
        assert_eq!(exchange.check_open(), Ok(()));
        assert!(exchange.read_client_byte(0x00).is_err());
        assert_eq!(exchange.check_open(), Err(NotifyWireError::Ended));
    }

    #[test]
    fn a_second_status_is_refused() {
        let mut exchange = accepted();
        assert_eq!(
            exchange.send_status(SubscribeStatus::Accepted),
            Err(NotifyWireError::StatusOutOfOrder)
        );
    }

    #[test]
    fn a_refused_status_ends_the_exchange_and_takes_no_client_byte() {
        for (status, byte) in [
            (SubscribeStatus::Denied, 0x01),
            (SubscribeStatus::NoCapacity, 0x02),
        ] {
            let mut exchange = NodeExchange::default();
            assert_eq!(exchange.send_status(status), Ok(byte));
            assert!(!exchange.may_write_frame());
            assert!(!exchange.awaits_answer());
            assert_eq!(
                exchange.send_frame(NodeFrame::Notice),
                Err(NotifyWireError::Ended)
            );
            assert_eq!(exchange.read_client_byte(0x00), Err(NotifyWireError::Ended));
        }
    }
}

mod client_order {
    use super::*;

    fn accepted() -> ClientExchange {
        let mut exchange = ClientExchange::new();
        assert_eq!(exchange.read_status(0x00), Ok(SubscribeStatus::Accepted));
        exchange
    }

    #[test]
    fn the_client_answers_the_status_and_each_frame_with_one_byte() {
        let mut exchange = accepted();
        assert!(exchange.owes_answer());
        assert_eq!(exchange.write_alive(), Ok(0x00));
        assert!(!exchange.owes_answer());
        assert_eq!(exchange.read_frame(0x01), Ok(NodeFrame::Notice));
        assert!(exchange.owes_answer());
        assert_eq!(exchange.write_alive(), Ok(0x00));
        assert_eq!(exchange.read_frame(0x00), Ok(NodeFrame::Heartbeat));
        assert_eq!(exchange.write_alive(), Ok(0x00));
    }

    #[test]
    fn a_second_answer_for_one_frame_is_refused() {
        let mut exchange = accepted();
        assert!(exchange.write_alive().is_ok());
        assert_eq!(
            exchange.write_alive(),
            Err(NotifyWireError::NothingToAnswer)
        );
    }

    #[test]
    fn no_answer_goes_before_the_status() {
        let mut exchange = ClientExchange::default();
        assert_eq!(
            exchange.write_alive(),
            Err(NotifyWireError::NothingToAnswer)
        );
    }

    #[test]
    fn a_frame_while_an_answer_is_owed_ends_the_stream() {
        let mut exchange = accepted();
        assert_eq!(
            exchange.read_frame(0x01),
            Err(NotifyWireError::FrameBeforeAnswer)
        );
        assert_eq!(exchange.write_alive(), Err(NotifyWireError::Ended));
    }

    #[test]
    fn a_node_byte_other_than_a_frame_ends_the_stream() {
        for byte in 2..=u8::MAX {
            let mut exchange = accepted();
            assert!(exchange.write_alive().is_ok());
            assert_eq!(
                exchange.read_frame(byte),
                Err(NotifyWireError::NotANodeFrame(byte))
            );
            assert_eq!(exchange.read_frame(0x00), Err(NotifyWireError::Ended));
        }
    }

    #[test]
    fn a_frame_before_the_status_is_read_is_refused() {
        let mut exchange = ClientExchange::new();
        assert_eq!(
            exchange.read_frame(0x01),
            Err(NotifyWireError::StatusOutOfOrder)
        );
    }

    #[test]
    fn a_status_byte_outside_the_set_ends_the_stream() {
        let mut exchange = ClientExchange::new();
        assert_eq!(
            exchange.read_status(0x03),
            Err(NotifyWireError::NotAStatus(3))
        );
        assert_eq!(
            exchange.read_status(0x00),
            Err(NotifyWireError::StatusOutOfOrder)
        );
    }

    #[test]
    fn a_refused_status_ends_the_exchange() {
        for (byte, status) in [
            (0x01, SubscribeStatus::Denied),
            (0x02, SubscribeStatus::NoCapacity),
        ] {
            let mut exchange = ClientExchange::new();
            assert_eq!(exchange.read_status(byte), Ok(status));
            assert!(!exchange.owes_answer());
            assert_eq!(exchange.read_frame(0x00), Err(NotifyWireError::Ended));
            assert_eq!(exchange.write_alive(), Err(NotifyWireError::Ended));
        }
    }

    #[test]
    fn a_second_status_is_refused() {
        let mut exchange = accepted();
        assert_eq!(
            exchange.read_status(0x00),
            Err(NotifyWireError::StatusOutOfOrder)
        );
    }
}

#[test]
fn a_node_and_a_client_exchange_agree_over_a_whole_conversation() {
    let mut node = NodeExchange::new();
    let mut client = ClientExchange::new();
    let status = node.send_status(SubscribeStatus::Accepted).unwrap();
    client.read_status(status).unwrap();
    for frame in [
        NodeFrame::Notice,
        NodeFrame::Heartbeat,
        NodeFrame::Heartbeat,
        NodeFrame::Notice,
    ] {
        let alive = client.write_alive().unwrap();
        node.read_client_byte(alive).unwrap();
        let byte = node.send_frame(frame).unwrap();
        assert_eq!(client.read_frame(byte), Ok(frame));
    }
}
