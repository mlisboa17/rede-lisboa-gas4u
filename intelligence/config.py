"""
Parametros configuraveis, mascaramento LGPD e controles de acesso separados
entre os modulos de Auditoria (prevencao de perdas) e Comercial (recuperacao).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = Path(os.getenv("INTELLIGENCE_DB_PATH", str(ROOT_DIR / "data" / "intelligence.db")))


@dataclass(frozen=True)
class AuditThresholds:
    """Parametros iniciais de auditoria (ajustaveis por realidade da rede)."""

    # Auditoria 1: repeticao do mesmo CPF/cliente no mesmo dia
    cpf_day_attention: int = 3
    cpf_day_investigate: int = 5
    cpf_day_high: int = 10

    # Intervalo muito curto entre abastecimentos do mesmo cliente (em minutos)
    short_interval_minutes: int = 15

    # Viagem impossivel: mesmo cliente em 2 postos distintos em poucos minutos
    impossible_travel_minutes: int = 20

    # Auditoria 2: concentracao anormal de clientes por frentista (mais rigida: >=15%)
    attendant_min_ops: int = 30
    attendant_top3_share_attention: float = 0.15
    attendant_top3_share_high: float = 0.30

    # Auditoria 3: exclusividade e conluio (cliente atendido pelos mesmos 1-2 frentistas)
    exclusivity_min_visits: int = 6
    exclusivity_min_ratio: float = 0.90
    collusion_min_visits_top1: int = 4
    collusion_top1_ratio: float = 0.50
    collusion_min_visits_top2: int = 6
    collusion_top2_ratio: float = 0.75
    collusion_min_station_attendants: int = 3

    # Volume atipico vs historico do cliente e teto de tanque (litros)
    volume_min_history: int = 4
    volume_median_multiplier: float = 2.5
    max_liters_light_fuel: float = 95.0  # Gasolina / Etanol (carros de passeio)
    max_liters_diesel: float = 350.0  # Diesel (utilitarios/caminhoes leves)

    # Desconto fora do padrao (% e valor individual em R$) — media real da rede ~2.3%
    max_normal_discount_pct: float = 4.5
    max_single_discount_rs: float = 30.0

    # Acumulo mensal de desconto por conta nao-frota (R$/mes)
    monthly_discount_attention_rs: float = 80.0
    monthly_discount_high_rs: float = 150.0

    # Horario atipico (madrugada)
    odd_hour_start: int = 0
    odd_hour_end: int = 5
    odd_hour_min_repeats: int = 2

    # Estornos / lancamentos manuais por posto/dia
    reversals_day_attention: int = 3
    manual_ops_day_attention: int = 5

    # Regra dedicada: rajada de fechamento de turno em conta nova (< 3 min, combustiveis distintos)
    # Janela noturna expandida para 20:00-23:59 (pico forense de 119 rajadas as 20h!)
    shift_burst_max_minutes: float = 3.0
    shift_burst_new_account_max_days: int = 15
    shift_burst_min_distinct_fuels: int = 2
    shift_burst_windows: tuple[tuple[str, str, str], ...] = (
        ("05:00", "06:30", "Fechamento Madrugada (05:00-06:30)"),
        ("17:00", "18:30", "Fechamento Tarde (17:00-18:30)"),
        ("20:00", "23:59", "Fechamento Noite (20:00-23:59)"),
    )

    # Rajada de combustiveis incompativeis (sem GNV) em contas antigas (>15d), qualquer horario
    old_account_burst_max_minutes: float = 5.0

    # Lastro WebPosto: minimo de ops com frentista no mesmo posto/dia para exigir match
    webposto_synced_day_min_ops: int = 3


@dataclass(frozen=True)
class CommercialThresholds:
    """Parametros do motor comercial, segmentacao e governanca WhatsApp/LGPD."""

    active_max_days: int = 15
    attention_max_days: int = 29
    inactive_max_days: int = 44
    high_risk_max_days: int = 60

    # Ciclo individual (mediana de intervalo entre abastecimentos)
    cycle_min_visits: int = 3
    cycle_overdue_multiplier: float = 1.6
    cycle_min_days_overdue: int = 10

    # Cliente VIP (exige recorrencia real >= 3 dias distintos em >= 2 semanas/meses)
    vip_min_monthly_spend: float = 600.0
    vip_min_visits_90d: int = 3
    vip_min_distinct_days: int = 3
    vip_min_distinct_weeks: int = 2

    # Queda de frequencia (ultimos 30d vs media mensal dos 60d anteriores)
    drop_min_baseline_monthly_visits: float = 3.0
    drop_ratio_threshold: float = 0.50  # queda >= 50%

    # Migracao de posto
    migration_min_prev_visits: int = 3
    migration_min_new_visits: int = 2

    # Governanca WhatsApp / LGPD
    campaign_cooldown_days: int = 21
    conversion_window_days: int = 14
    default_ddd: str = "81"  # Pernambuco (Olinda / Paulista / Abreu e Lima)


def clean_digits(value: Optional[str]) -> Optional[str]:
    """Extrai apenas digitos; devolve None se vazio ou apenas zeros."""
    if not value:
        return None
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    if not digits or set(digits) <= {"0"}:
        return None
    return digits


def normalize_phone_br(phone: Optional[str], default_ddd: str = "81") -> Optional[str]:
    """Normaliza telefone brasileiro para E.164 (+55DDDNXXXXXXXX)."""
    digits = clean_digits(phone)
    if not digits:
        return None
    if len(digits) in (12, 13) and digits.startswith("55"):
        return f"+{digits}"
    if len(digits) in (10, 11):
        return f"+55{digits}"
    if len(digits) in (8, 9):
        return f"+55{default_ddd}{digits}"
    return None


def mask_cpf(cpf: Optional[str]) -> Optional[str]:
    """Mascara CPF para exposicao segura (minimizacao LGPD): ***.456.789-**."""
    digits = clean_digits(cpf)
    if not digits:
        return None
    if len(digits) != 11:
        return "***"
    return f"***.{digits[3:6]}.{digits[6:9]}-**"


def mask_phone(phone: Optional[str]) -> Optional[str]:
    """Mascara telefone mantendo apenas DDD e 4 ultimos digitos."""
    digits = clean_digits(phone)
    if not digits or len(digits) < 8:
        return None
    return f"*****-{digits[-4:]}"
