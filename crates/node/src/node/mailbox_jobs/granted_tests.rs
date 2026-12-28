// SPDX-License-Identifier: AGPL-3.0-only
//! The answer to a member on a connection of his network waits for nothing; one that the
//! file could not decide waits as a refusal does (ADR 0039 section 2.2).

use std::time::Duration;

use pigeon_proto::mailbox_v1::ReserveIntro;
use tokio::time::Instant;

use super::*;
use crate::{
    connection_gate::SourcePrefix,
    directory::test_support::{Account, Device},
    networks::{
        PRIVATE_REFUSAL_FLOOR,
        test_support::{ONE, Scene, id, proof, unreadable},
    },
    registry::rate::RegisterRate,
};

const HANG_GUARD: Duration = Duration::from_secs(30);

fn caller() -> Caller {
    Caller {
        local: PeerId::random(),
        remote: PeerId::random(),
        source: Some(SourceKeys::single_level(SourcePrefix::V4(1))),
        replica_treatment: false,
    }
}

#[tokio::test(start_paused = true)]
async fn the_answer_to_a_member_does_not_wait_and_its_failure_does() {
    let scene = Scene::new();
    let (alice, device) = (Account::alice(), Device::new(1));
    scene.bring_in(ONE, &alice, &device);
    let networks = scene.open();
    let member = proof(&alice, &device).1;
    let raw = scene.raw(ONE);
    for (readable, waits, code) in [
        (true, Duration::ZERO, ErrorCode::Denied),
        (false, PRIVATE_REFUSAL_FLOOR, ErrorCode::Internal),
    ] {
        if !readable {
            unreadable(&raw);
        }
        let limiter = RegisterLimiter::new(RegisterRate::new(10, 60).unwrap(), 16);
        let limits = MailboxJobLimits::new(1, 1, 1).unwrap();
        let budgets = MailboxBudgets::new(128, 128).unwrap();
        let mut jobs = MailboxJobs::<()>::none(&limits, &budgets, limiter);
        // The device has no queue here: his own network says so at once.
        let request = Request::ReserveIntro(ReserveIntro {
            account_id: alice.account_id_bytes(),
            device_id: 1,
        });
        let route = networks.mailbox(&id(ONE), Some(&member), &request);
        let start = Instant::now();
        jobs.start_routed(route, &caller(), request, None, (), start.into_std());
        let answer = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
            .await
            .expect("hang guard: the answer")
            .unwrap();
        assert_eq!(answer.response, Response::Error(code));
        assert_eq!(start.elapsed(), waits, "{code:?}");
    }
}
