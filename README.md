# Protocol Jericho v2.3.1 (`jerico-sim`)
**Motor de Atestación Verificable e Inmutabilidad de Evidencia para Auditoría Físico-Contable en Infraestructura de IA**

`Protocol Jericho v2.3.1` es un sistema determinista de auditoría cuantitativa y atestación criptográfica (ZK-EVM) diseñado para detectar y certificar asimetrías estructurales entre la degradación física del silicio en centros de datos de alta densidad y los calendarios contables o pasivos fuera de balance declarados ante la SEC.

> **Posicionamiento:** El protocolo opera exclusivamente como un instrumento técnico neutral de medición y verificación. No emite acusaciones subjetivas sobre intención directiva ni asesoría legal o financiera; entrega evidencia matemática reproducible y trazabilidad cronológica para comités de riesgo, mesas institucionales y entidades públicas.

---

## 1. Tesis Central: Termodinámica antes que Contabilidad

El motor invierte el enfoque contable tradicional: **la física del hardware dicta la viabilidad financiera**.

| Dimensión | Realidad Física / Contractual | Registro Contable Tradicional | Brecha / Exposición |
| :--- | :--- | :--- | :--- |
| **Vida Útil del Hardware (`< 5 nm`)** | **2.50 – 2.75 años** (~30 meses) por electromigración del cobre a **85–90 °C** (Ecuación de Black) | **5.50 – 6.00 años** (amortización lineal bajo **FASB ASC 360**) | **52.27 % (5,227 bps)** de descalce; **35.24 %** de sobreestimación de valor en libros (Factor Omega) |
| **Caso Base Empírico (`AWS mx-central-1`, Querétaro)** | Arranque: **14-ene-2025** · Hito 22m: **14-nov-2026** (`16,056 h`) · Horizonte 30m: **14-jul-2027** (`21,864 h`) | Calendario contable estándar a 5 años (`43,800 h`) | Hasta **107.39 %** de desgaste proyectado a 30 meses bajo estrés térmico sostenido (`95 °C`, `J_ratio = 1.1`) |
| **Pasivos Fuera de Balance (`ASC 842` / `ASC 440`)** | Arrendamientos *build-to-suit* no iniciados + contratos eléctricos incondicionales *Take-or-Pay* | Relegados a notas explicativas fuera del balance principal | Caso base: **\$31.0B USD** (`$19.2B` ASC 842 + `$11.8B` ASC 440) y **\$45.5B USD** de exposición a *cross-default* a 12 meses |

### Comparables Sectoriales Monitoreados (SEC EDGAR)
* **Microsoft (`MSFT`):** **\$557.7B USD** en compromisos fuera de balance (`$329.1B` ASC 842 + `$194.1B` ASC 440 + `$34.6B` en construcción).
* **Nvidia (`NVDA`):** **\$518.0B USD** en compromisos combinados (incluyendo garantías residuales con SB Energy para filiales de OpenAI).
* **Oracle (`ORCL`):** **\$261.0B USD** en compromisos fuera de balance y **\$553.0B USD** en RPO.
* **Gobernanza (`Form 4`):** Las ventas discrecionales sin escudo `10b5-1` (`<aff10b5One> = false`, Código S; ref. `$946.6M USD`) operan únicamente como **ponderador de severidad no bloqueante**. El detonante principal es la matemática pura de la deuda estructural.

---

## 2. Arquitectura del Repositorio

El sistema separa estrictamente la ingesta determinista *off-chain*, el circuito de prueba confidencial (*"Cartulina Negra"*) y el cortacircuitos de ejecución en la EVM:

```text
├── pipeline/
│   └── preprocess_pipeline.js           # Ingesta local de binarios SEC EDGAR, árbol Merkle Poseidon-BN254 (MERKLE_DEPTH=8) y evidence_hash_250b (SHA-256)
├── noir_circuit/
│   ├── src/main.nr                      # Circuito Noir (UltraHonk / BN254) · Vector público bytes32 (7 entradas públicas + 3 salidas booleanas)
│   └── Prover.toml                      # Parámetros calibrados por emisora
├── contracts/src/
│   ├── JericoTimelockManager.sol        # Cuarentena reversible 90d (Form 10-Q -> PENDING_90D) vs. definitivo (Form 10-K -> FROZEN_DEFINITIVE)
│   └── JericoLiquidityOracleAggregator.sol # Cortacircuitos por histéresis de 48h (< 8,500 bps en 3 muestras >= 16h; reset >= 8,800 bps)
└── .gitignore                           # Excluye artefactos compilados, caché y salidas pesadas
mkdir -p "$HOME/jerico-sim/noir_circuit/src" "$HOME/jerico-sim/paquete_entregable_v2.3.1" && cd "$HOME/jerico-sim/noir_circuit" && \
cat << 'EOF' > src/main.nr
// ============================================================================
// PROTOCOLO JERICÓ v2.3.1 — CIRCUITO ZK NOIR (UltraHonk / BN254)
// Expediente: JRC-20261207-01 | Vector Público Estandarizado: bytes32[10]
// ============================================================================

fn main(
    // --- ENTRADAS PRIVADAS (WITNESS - SE RETIENEN EN BÓVEDA AES-256) ---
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

    // --- 7 ENTRADAS PÚBLICAS (PUBLIC INPUTS [0..6]) ---
    pub audit_10k: Field,
    pub evidence_hash_250b: Field,
    pub merkle_root_xbrl: Field,
    pub usa_proxy_estadistico: Field,
    pub es_neocloud_pura: Field,
    pub quarter_id: Field,
    pub ticker_hash: Field
) -> pub [Field; 3] {
    // 1. Integridad criptográfica y fidelidad documental Nivel 1 >= 80%
    assert(evidence_hash_250b != 0);
    assert(merkle_root_xbrl != 0);
    assert(total_commitments_usd > 0);
    assert(accounting_life_months > real_physical_life_months);
    assert(volumen_nivel_1_sec * 100 >= total_commitments_usd * 80);

    // 2. Cálculo determinista del descalce físico-contable (ASC 360 vs Ecuación de Black)
    let gap_months = accounting_life_months - real_physical_life_months;
    let mismatch_bps = (gap_months * 10000) / accounting_life_months;

    // 3. Umbral efectivo con penalización heterocedástica si usa proxy estadístico
    assert((usa_proxy_estadistico == 0) | (usa_proxy_estadistico == 1));
    let proxy_penalty = if usa_proxy_estadistico == 1 {
        std_dev_proxy_bps * 2
    } else {
        0
    };
    let effective_threshold_bps = min_mismatch_bps + proxy_penalty;
    let colision_asc360 = mismatch_bps >= effective_threshold_bps;

    // 4. Bifurcación de solvencia (Neocloud pura vs Hiperescalador)
    assert((es_neocloud_pura == 0) | (es_neocloud_pura == 1));
    let asfixia_12m = liquidez_nivel_1_usd < vencimientos_12m_usd;

    let solvencia_comprometida = if es_neocloud_pura == 1 {
        asfixia_12m
    } else {
        let apalancamiento_excesivo = (total_commitments_usd * 100) > (ebitda_no_ia_usd * 350);
        asfixia_12m | apalancamiento_excesivo
    };

    // 5. Ponderador no bloqueante Form 4 (<aff10b5One> = false)
    let _agravante_form4 = form4_discretionary_usd >= 1000000;

    // 6. Veredicto binario y enrutamiento de Timelock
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
        30, 72,
        135900000000, 151000000000,
        3200000000, 10970000000,
        1500000000,
        5127, 250,
        0,
        0,
        0x2ef2f72d680b6962b10e7c815c4532989db5ed6a7cda0be80c2786eaa34dbdef,
        0x02a8f9c14b7e3d119044a2c8e1f09b37d6512c8e901a4f7b2c3d4e5f60718293,
        0, 1, 202604, 0x43525756
    );
    assert(out[0] == 1);
    assert(out[1] == 0);
    assert(out[2] == 1);
}

#[test]
fn test_oracle_10k_ejecucion_definitiva() {
    let out = main(
        30, 72,
        290000000000, 322200000000,
        11000000000, 18000000000,
        22000000000,
        5227, 0,
        0,
        1,
        0x1111222233334444,
        0x5555666677778888,
        0, 0, 202701, 0x4f52434c
    );
    assert(out[0] == 1);
    assert(out[1] == 1);
    assert(out[2] == 0);
}

#[test(should_fail)]
fn test_rechaza_baja_fidelidad_sec_menor_80_pct() {
    let _ = main(
        30, 72,
        70000000000, 100000000000,
        3000000000, 10000000000,
        1500000000, 5127, 0, 0,
        0x1234, 0x5678, 0, 1, 202604, 0x43525756
    );
}
