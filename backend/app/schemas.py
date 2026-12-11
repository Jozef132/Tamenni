"""Strict Pydantic schemas for SMS Guard backend proxy API."""

from __future__ import annotations

from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class SignalInput(BaseModel):
    signal_id: str
    score: float = Field(ge=-1.0, le=100.0)
    reason_ar: str
    triggered: bool = False


class SenderMeta(BaseModel):
    raw: str
    sender_type: Literal["alphanumeric", "mobile", "short_code", "international"]
    in_verified_config: bool = False
    matched_brand_id: Optional[str] = None
    in_contacts: bool = False
    prior_message_count: int = 0


class ExtractedEntitiesPayload(BaseModel):
    urls: List[str] = Field(default_factory=list)
    phones: List[str] = Field(default_factory=list)
    mobile_phones: List[str] = Field(default_factory=list)
    amounts: List[float] = Field(default_factory=list)
    stated_balances: List[float] = Field(default_factory=list)
    tx_ids: List[str] = Field(default_factory=list)


class OnDeviceMlSummary(BaseModel):
    scam_probability: float = Field(ge=0.0, le=1.0)
    intent_action_pressure: float = Field(ge=0.0, le=1.0)
    intent_credential_request: float = Field(ge=0.0, le=1.0)
    intent_financial_claim: float = Field(ge=0.0, le=1.0)
    uncertainty: float = Field(ge=0.0, le=1.0)


class AnalyzeRequest(BaseModel):
    sanitized_message: str = Field(min_length=1, max_length=3000)
    sender: SenderMeta
    entities: ExtractedEntitiesPayload = Field(default_factory=ExtractedEntitiesPayload)
    on_device_ml: OnDeviceMlSummary
    local_signals: List[SignalInput] = Field(default_factory=list)
    user_expected_transaction: Optional[bool] = None
    locale: str = "ar-EG"
    bypass_pattern_cache: bool = False


class UrlFinding(BaseModel):
    original_url: str
    expanded_url: str
    registrable_domain: str
    is_shortener: bool = False
    suspicious_tld: bool = False
    lookalike_brand: Optional[str] = None
    lookalike_similarity: float = 0.0
    domain_age_days: Optional[int] = None
    safe_browsing_flagged: bool = False
    virustotal_malicious: int = 0
    is_ip_literal: bool = False
    is_non_https: bool = False
    has_homoglyph_or_punycode: bool = False
    risk_score: float = Field(ge=0.0, le=100.0)
    reason_ar: str


class UrlCheckRequest(BaseModel):
    urls: List[str] = Field(default_factory=list, max_length=10)


class UrlCheckResponse(BaseModel):
    max_risk_score: float
    summary_reason_ar: str
    findings: List[UrlFinding]


class IntentAssessment(BaseModel):
    score: int = Field(ge=0, le=100)
    category: str
    reason_egyptian_arabic: str


class ConsistencyAssessment(BaseModel):
    score: int = Field(ge=0, le=100)
    plausible: bool
    reason_egyptian_arabic: str


class LlmVerdictResponse(BaseModel):
    verdict: Literal["safe", "suspicious", "scam", "unsure"]
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    scam_type: str
    reasons: List[str] = Field(min_length=1, max_length=6)
    what_to_verify: List[str] = Field(min_length=1, max_length=6)
    recommended_action: str
    intent_assessment: Optional[IntentAssessment] = None
    consistency_assessment: Optional[ConsistencyAssessment] = None
    used_fallback: bool = False
    from_pattern_cache: bool = False
    cache_similarity: Optional[float] = None


class ReputationLookupRequest(BaseModel):
    sender: str
    urls: List[str] = Field(default_factory=list)


class ReputationRecordView(BaseModel):
    key_type: Literal["sender", "url", "domain"]
    scam_reports: int
    legit_reports: int
    reputation_risk_score: float


class ReputationLookupResponse(BaseModel):
    overall_risk_score: float
    reason_ar: str
    records: List[ReputationRecordView]


class ReputationReportRequest(BaseModel):
    sender: Optional[str] = None
    urls: List[str] = Field(default_factory=list)
    report_type: Literal["scam", "legit"]
    scam_type: Optional[str] = None


class AnalyzeResponse(BaseModel):
    llm_verdict: LlmVerdictResponse
    url_analysis: UrlCheckResponse
    reputation: ReputationLookupResponse
    server_pii_scrub_applied: bool


class FamilyAlertRequest(BaseModel):
    trusted_contact_label: str = Field(max_length=80)
    masked_summary_ar: str = Field(max_length=500)
    sender_display: str = Field(max_length=80)
    risk_score: int = Field(ge=0, le=100)
    scam_type: str = Field(max_length=64)


class GlobalWeightsResponse(BaseModel):
    model_version: int
    total_samples: int
    total_contributors: int
    bias: float
    weights: List[float]
    updated_at: str


class FederatedUpdateRequest(BaseModel):
    sample_count: int = Field(ge=1, le=5000)
    user_corrections: int = Field(ge=0, le=1000)
    delta_bias: float
    delta_weights: List[float]


class PatternFeedbackRequest(BaseModel):
    sanitized_message: str = Field(min_length=1, max_length=3000)
    sender_type: Literal["alphanumeric", "mobile", "short_code", "international"]
    matched_brand_id: Optional[str] = None
    urls: List[str] = Field(default_factory=list)
    is_scam: bool
    scam_type: Optional[str] = None
    reasons_ar: List[str] = Field(default_factory=list)


