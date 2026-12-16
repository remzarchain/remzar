#![no_main]
use libfuzzer_sys::fuzz_target;
use remzar::consensus::por_005_time_management::{TimeConfig,TimeManager,LocalMintStage};
use remzar::utility::alpha_001_global_configuration::GlobalConfiguration as Config;

// Stateful timing-policy boundary: no sleeps and no wall-clock dependency.
// It tests production admission/deadline APIs, not a simulated puzzle solver.
#[derive(Clone,Copy)]
struct Candidate { height:u64, parent:u64, timestamp:u64, round:u64, deadline:u64 }
fn expected(tm:&TimeManager,height:u64,t:u64)->(u64,u64) {
    let slot_len=tm.block_interval_secs(); let window=tm.failover_window_secs();
    let start=1_700_000_000+(height-1)*slot_len;
    let elapsed=t-start; let within=elapsed%slot_len;
    let round_in_slot=(within/window).min(tm.failover_max_rounds()-1);
    let round=(elapsed/slot_len)*tm.failover_max_rounds()+round_in_slot;
    let round_end=t-(within-round_in_slot*window)+window;
    let slot_end=1_700_000_000+((t-1_700_000_000)/slot_len)*slot_len+tm.proposal_deadline_secs();
    (round,round_end.min(slot_end))
}
fuzz_target!(|data:&[u8]| {
    let tm=TimeManager::new_checked(TimeConfig::from_genesis_ts(1_700_000_000)).unwrap();
    let mut height=1u64; let mut parent=1u64; let mut now=1_700_000_000u64;
    let mut solving:Option<Candidate>=None; let mut staged:Option<Candidate>=None;
    let mut assembled:Option<Candidate>=None;
    // Mandatory prefix reaches start/stage/assembly even for an empty input.
    let events=[1,2,3,4].into_iter().chain(data.iter().copied().take(96));
    for op in events {
        match op%8 {
            0 => now+=1+(op as u64/8)%31,
            1 => {
                if let Some(b)=tm.local_proposal_budget(height,now).unwrap() {
                    let (round,end)=expected(&tm,height,now);
                    assert_eq!((b.round,b.publication_end_unix),(round,end));
                    assert!(b.puzzle_budget_secs>0 && now+b.puzzle_budget_secs<end);
                    solving=Some(Candidate {height,parent,timestamp:now,round,deadline:end});
                }
            }
            2 => { if let Some(c)=solving.take() { if c.parent==parent && c.height==height {staged=Some(c);} } }
            3 => {
                if let Some(c)=staged {
                    let actual=tm.local_assembly_budget_secs(c.height,c.timestamp,now).unwrap();
                    let budget=c.deadline.checked_sub(now)
                        .and_then(|n|n.checked_sub(Config::LOCAL_MINT_CLOCK_UNCERTAINTY_SECS))
                        .filter(|n|*n>0);
                    assert_eq!(actual,if now<c.timestamp {None} else {budget});
                    if actual.is_some() && c.parent==parent && c.height==height { assembled=Some(c); }
                }
            }
            4 => {
                if let Some(c)=assembled.take() {
                    let remaining=tm.local_assembly_budget_secs(c.height,c.timestamp,now).unwrap();
                    if remaining.is_some() && c.parent==parent && c.height==height {
                        assert!(now<c.deadline);
                        assert_eq!(tm.round_for_height_from_block_timestamp(c.height,c.timestamp).unwrap().0,c.round);
                        assert_eq!(tm.local_publication_end_unix(c.height,c.timestamp).unwrap(),c.deadline);
                    }
                }
            }
            5 => {parent+=1; if op&8!=0 {height+=1;} solving=None;staged=None;assembled=None;}
            6 => {now+=tm.block_interval_secs();}
            _ => {solving=None;staged=None;assembled=None;}
        }
        if let Some(round)=tm.local_attempt_round(height,now,LocalMintStage::NeedsPuzzle).unwrap() {
            assert_eq!(round,expected(&tm,height,now).0);
        }
        for c in [solving,staged,assembled].into_iter().flatten() {
            assert_eq!((c.height,c.parent),(height,parent));
            // Moving the clock must never move an existing candidate's deadline.
            assert_eq!(tm.local_publication_end_unix(c.height,c.timestamp).unwrap(),c.deadline);
        }
    }
});
