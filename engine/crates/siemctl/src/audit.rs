//! `siemctl audit verify` : relit tout le journal d'audit (index siem-audit) et
//! recalcule la chaîne d'empreintes (ADR-0008). Signale la première rupture.

use anyhow::{Result, bail};

pub async fn verify(
    url: &str,
    password: &str,
    ca_pem: &[u8],
    index: &str,
    expect_head: Option<&str>,
) -> Result<()> {
    let store = siem_audit::Store::new(url, "admin", password, Some(ca_pem))?.with_index(index);
    let docs = store.fetch_all().await?;
    let report = siem_audit::verify(&docs);
    println!(
        "{} enregistrement(s) vérifié(s) sur {}",
        report.count,
        docs.len()
    );
    println!("tête de chaîne : {}", report.head);
    if let Some(b) = report.first_break {
        bail!("RUPTURE au numéro {} : {}", b.seq, b.reason);
    }
    if let Some(h) = expect_head
        && !report.head.starts_with(h)
    {
        bail!("la tête de chaîne ne correspond pas à l'ancre fournie ({h}) : journal réécrit ?");
    }
    println!("chaîne intacte");
    Ok(())
}
