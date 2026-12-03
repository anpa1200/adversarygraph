"""Batch the current intake and entity context for a page of report previews."""
from __future__ import annotations

import json

from sqlalchemy import String, cast, func, select
from sqlalchemy.orm import load_only

from app.models.analysis import AnalysisSession
from app.models.attack import AptGroup
from app.models.ioc import IOCIndicator
from app.models.operations import ReportIntake
from app.services.report_intake import latest_report_intake_id_subquery


async def collection_context(db, pairs):
    if not pairs:
        return {}, {}, {}
    session_ids = [sess.id for sess, _ in pairs]
    # Preserve the single-report selection policy, including the legacy notes
    # fallback, with one round trip for the entire page.
    legacy = (
        select(ReportIntake.id)
        .where(ReportIntake.analyst_notes.ilike("%" + cast(AnalysisSession.id, String) + "%"))
        .order_by(ReportIntake.updated_at.desc(), ReportIntake.id.desc())
        .limit(1).correlate_except(ReportIntake).scalar_subquery()
    )
    rows = await db.execute(
        select(AnalysisSession.id, ReportIntake)
        .outerjoin(ReportIntake, ReportIntake.id == func.coalesce(
            latest_report_intake_id_subquery(AnalysisSession.id), legacy,
        ))
        .where(AnalysisSession.id.in_(session_ids))
        .options(load_only(
            ReportIntake.id, ReportIntake.title, ReportIntake.url, ReportIntake.publisher,
            ReportIntake.status, ReportIntake.summary, ReportIntake.source_reliability,
            ReportIntake.actor_ids, ReportIntake.technique_ids, ReportIntake.indicators,
            ReportIntake.analyst_notes,
        ))
    )
    intakes = {session_id: intake for session_id, intake in rows.all() if intake is not None}
    group_ids: set[str] = set()
    sources: set[str] = set()
    for sess, res in pairs:
        group_ids.update(str(item.get("group_attack_id")) for item in res.apt_matches or [] if item.get("group_attack_id"))
        intake = intakes.get(sess.id)
        if intake is None:
            continue
        group_ids.update(str(item) for item in intake.actor_ids or [] if str(item).startswith("G"))
        try:
            notes = json.loads(intake.analyst_notes or "{}")
        except (TypeError, ValueError):
            notes = {}
        source = str(notes.get("ioc_source_id") or "").strip() if isinstance(notes, dict) else ""
        if source:
            sources.add(source)
    groups: dict = {}
    if group_ids:
        rows = await db.execute(select(AptGroup).where(
            AptGroup.domain.in_({sess.domain for sess, _ in pairs}), AptGroup.attack_id.in_(group_ids),
        ).options(load_only(AptGroup.attack_id, AptGroup.domain, AptGroup.name, AptGroup.aliases)))
        for group in rows.scalars().all():
            groups.setdefault(group.domain, {})[group.attack_id] = group
    indicators: dict = {}
    if sources:
        ranked = select(
            IOCIndicator.id,
            func.row_number().over(partition_by=IOCIndicator.source_id, order_by=IOCIndicator.id).label("position"),
        ).where(IOCIndicator.source_id.in_(sources)).subquery()
        rows = await db.execute(
            select(IOCIndicator).join(ranked, ranked.c.id == IOCIndicator.id)
            .where(ranked.c.position <= 300).order_by(IOCIndicator.id)
            .options(load_only(IOCIndicator.id, IOCIndicator.source_id, IOCIndicator.value,
                               IOCIndicator.indicator_type, IOCIndicator.confidence))
        )
        for indicator in rows.scalars().all():
            indicators.setdefault(indicator.source_id, []).append(indicator)
    return intakes, groups, indicators
