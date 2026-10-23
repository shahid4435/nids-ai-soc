"""CLI for offline incident creation, querying and non-response lifecycle state."""

import argparse
import json
from pathlib import Path

from .investigation import Investigator
from .repository import IncidentRepository


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="Correlate an existing verified evidence store")
    create.add_argument("--evidence", type=Path, required=True)
    create.add_argument("--output", type=Path, required=True)
    for name in ("list", "show", "status", "observables", "timeline", "analysis", "ai-analysis", "attack-mappings",
                 "review-target", "review", "reviews", "recommendations", "report"):
        command = commands.add_parser(name)
        command.add_argument("--store", type=Path, required=True)
        if name != "list":
            command.add_argument("--incident", required=True)
        if name in ("review-target", "review"):
            command.add_argument("--mapping", help="Exact mapping ID; omit to review the deterministic analysis")
        if name == "review":
            command.add_argument("--decision", choices=("approved", "rejected", "needs_more_evidence"), required=True)
            command.add_argument("--reviewer", required=True, help="Caller-supplied identity; no authentication implied")
            command.add_argument("--rationale", required=True)
            command.add_argument("--expected-target-sha256", required=True, help="Digest from the reviewed review-target output")
        if name == "recommendations":
            command.add_argument("--review", required=True, help="Exact recorded review ID")
        if name == "ai-analysis":
            command.add_argument("--mock", action="store_true", help="Offline fixture; not an actual LLM")
        if name == "report":
            command.add_argument("--format", choices=("json", "markdown"), default="json")
            command.add_argument("--report-id", help="Exact report ID, required with --saved")
        if name == "status":
            command.add_argument("--status", choices=("REVIEWED", "CLOSED"), required=True)
        if name in ("observables", "timeline", "analysis", "attack-mappings", "recommendations", "ai-analysis", "report"):
            mode = command.add_mutually_exclusive_group()
            mode.add_argument("--persist", action="store_true")
            mode.add_argument("--saved", action="store_true")
            if name == "analysis":
                mode.add_argument("--context", action="store_true", help="Provider-neutral untrusted-data context export; no LLM call")
        if name == "timeline":
            command.add_argument("--text", action="store_true", help="Readable display; not a total temporal order")
    args = parser.parse_args()
    if args.command == "report" and bool(args.report_id) != bool(args.saved):
        parser.error("--saved and --report-id must be supplied together")
    if args.command == "ai-analysis" and args.saved and args.mock:
        parser.error("--mock generates an offline fixture; do not use with --saved")
    try:
        if args.command == "create":
            result = IncidentRepository.create(args.evidence, args.output).list_incidents()
        else:
            repository = IncidentRepository(args.store)
            if args.command == "list":
                result = repository.list_incidents()
            elif args.command == "show":
                result = Investigator(repository).investigate(args.incident)
            elif args.command == "report":
                if args.persist:
                    result = repository.save_report(args.incident)
                else:
                    result = Investigator(repository).report(args.incident, persisted=args.saved, report_id=args.report_id)
            elif args.command == "review-target":
                result = repository.review_target(args.incident, args.mapping)
            elif args.command == "review":
                result = repository.submit_review(args.incident, decision=args.decision, reviewer=args.reviewer,
                    rationale=args.rationale, mapping_id=args.mapping, expected_target_sha256=args.expected_target_sha256)
            elif args.command == "reviews":
                result = repository.load_reviews(args.incident)
            elif args.command == "recommendations":
                if args.persist:
                    result = repository.save_response_recommendations(args.incident, args.review)
                else:
                    result = Investigator(repository).response_recommendations(args.incident, args.review, persisted=args.saved)
            elif args.command == "observables":
                if args.persist:
                    result = repository.save_observables(args.incident)
                else:
                    result = Investigator(repository).observables(args.incident, persisted=args.saved)
            elif args.command == "timeline":
                if args.persist:
                    result = repository.save_timeline(args.incident)
                else:
                    result = Investigator(repository).timeline(args.incident, persisted=args.saved)
            elif args.command == "attack-mappings":
                if args.persist:
                    result = repository.save_attack_mappings(args.incident)
                else:
                    result = Investigator(repository).attack_mappings(args.incident, persisted=args.saved)
            elif args.command == "ai-analysis":
                from .ai_analysis import MockProvider
                if args.saved:
                    result = repository.load_ai_analysis(args.incident)['result']
                else:
                    metadata = dict(provider_name="offline-mock" if args.mock else "unconfigured",
                                    model_name="deterministic-fixture-v1" if args.mock else "unspecified")
                    provider = MockProvider() if args.mock else None
                    if args.persist:
                        result = repository.save_ai_analysis(args.incident, provider, **metadata)['result']
                    else:
                        result = Investigator(repository).ai_analysis(args.incident, provider, **metadata)
            elif args.command == "analysis":
                if args.context:
                    result = Investigator(repository).analysis_context(args.incident)
                elif args.persist:
                    result = repository.save_analysis(args.incident)
                else:
                    result = Investigator(repository).analysis(args.incident, persisted=args.saved)
            else:
                result = repository.set_status(args.incident, args.status)
    except (ValueError, OSError, KeyError) as exc:
        parser.error(str(exc))
    if args.command == "report" and args.format == "markdown":
        try:
            print(Investigator(repository).report_markdown(result), end="")
        except (ValueError, OSError, KeyError) as exc:
            parser.error(str(exc))
    elif args.command == "timeline" and args.text:
        from .timeline import render_text
        print(render_text(result))
    else:
        print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
