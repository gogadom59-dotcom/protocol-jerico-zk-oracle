fn main(
    real_physical_life_months: u64,
    accounting_life_months: u64,
    volumen_nivel_1_sec: u64,
    total_commitments_usd: u64,
    liquidez_nivel_1_usd: u64,
    vencimientos_12m_usd: u64,
    ebitda_no_ia_usd: u64,
    min_mismatch_bps: u64,
    std_dev_proxy_bps: u64,
    form4_discretionary_usd: u64,
    audit_10k: pub Field,
    evidence_hash_250b: pub Field,
    merkle_root_xbrl: pub Field,
    usa_proxy_estadistico: pub Field,
    es_neocloud_pura: pub Field,
    _quarter_id: pub Field,
    _ticker_hash: pub Field
) -> pub [Field; 3] {
    assert(evidence_hash_250b != 0);
    assert(merkle_root_xbrl != 0);
    assert(total_commitments_usd > 0);
    assert(accounting_life_months > real_physical_life_months);
    assert(volumen_nivel_1_sec * 100 >= total_commitments_usd * 80);

    let gap_months = accounting_life_months - real_physical_life_months;
    let mismatch_bps = (gap_months * 10000) / accounting_life_months;

    assert((usa_proxy_estadistico == 0) | (usa_proxy_estadistico == 1));
    let proxy_penalty = if usa_proxy_estadistico == 1 { std_dev_proxy_bps * 2 } else { 0 };
    let effective_threshold_bps = min_mismatch_bps + proxy_penalty;
    let colision_asc360 = mismatch_bps >= effective_threshold_bps;

    assert((es_neocloud_pura == 0) | (es_neocloud_pura == 1));
    let asfixia_12m = liquidez_nivel_1_usd < vencimientos_12m_usd;
    let solvencia_comprometida = if es_neocloud_pura == 1 {
        asfixia_12m
    } else {
        let apalancamiento_excesivo = (total_commitments_usd * 100) > (ebitda_no_ia_usd * 350);
        asfixia_12m | apalancamiento_excesivo
    };

    let _agravante_form4 = form4_discretionary_usd >= 1000000;
    let riesgo_detectado = colision_asc360 & solvencia_comprometida;
    assert((audit_10k == 0) | (audit_10k == 1));

    let ejecucion_definitiva = if riesgo_detectado & (audit_10k == 1) { 1 } else { 0 };
    let timelock_preventivo = if riesgo_detectado & (audit_10k == 0) { 1 } else { 0 };
    let flag_riesgo = if riesgo_detectado { 1 } else { 0 };

    [flag_riesgo, ejecucion_definitiva, timelock_preventivo]
}

#[test]
fn test_coreweave_q3_10q_timelock_preventivo() {
    let out = main(
        30, 72, 135900000000, 151000000000, 3200000000, 10970000000,
        1500000000, 5127, 250, 0, 0,
        0x2ef2f72d680b6962b10e7c815c4532989db5ed6a7cda0be80c2786eaa34dbdef,
        0x02a8f9c14b7e3d119044a2c8e1f09b37d6512c8e901a4f7b2c3d4e5f60718293,
        0, 1, 202604, 0x43525756
    );
    assert((out[0] == 1) & (out[1] == 0) & (out[2] == 1));
}

#[test]
fn test_oracle_10k_ejecucion_definitiva() {
    let out = main(
        30, 72, 290000000000, 322200000000, 11000000000, 18000000000,
        22000000000, 5227, 0, 0, 1,
        0x1111222233334444, 0x5555666677778888,
        0, 0, 202701, 0x4f52434c
    );
    assert((out[0] == 1) & (out[1] == 1) & (out[2] == 0));
}

#[test(should_fail)]
fn test_rechaza_baja_fidelidad_sec_menor_80_pct() {
    let _ = main(
        30, 72, 70000000000, 100000000000, 3000000000, 10000000000,
        1500000000, 5127, 0, 0, 0, 0x1234, 0x5678, 0, 1, 202604, 0x43525756
    );
}
