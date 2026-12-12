#!/usr/bin/env python3
"""Bangun dataset instruksi (JSONL, format chat) dari data hasil crawler untuk fine-tuning.

Keluaran: data/training/train.jsonl dan val.jsonl, satu baris = {"messages": [...]}.
Atomic Red Team hanya dipakai nama dan deskripsinya; perintah executor sengaja tidak disertakan.
"""
import argparse
import glob
import json
import random
import re
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
SYSTEM = ("You are a cyber threat intelligence assistant. Answer precisely from MITRE ATT&CK, "
          "D3FEND, CWE, CAPEC, CISA KEV, NVD and EPSS knowledge. If you are unsure, say so.")


def load(rel):
    p = DATA / rel
    return json.load(open(p)) if p.exists() else None


def clean(text, limit=1200):
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"<code>|</code>", "`", text)
    text = re.sub(r"\[([^\]]+)\]\(https?://[^)]*\)", r"\1", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "..."


def ex(question, answer):
    return {"messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": question},
                         {"role": "assistant", "content": answer}]}


def attack_examples():
    techs = load("attack/techniques.json") or []
    d3 = {m["attack_technique_id"]: m for m in (load("d3fend/attack_to_defend.json") or [])}
    atomic = {a["technique_id"]: a for a in (load("atomic_red_team/atomic_tests.json") or [])}
    for t in techs:
        tid, name = t["technique_id"], t["name"]
        kind = "sub-technique" if t.get("is_subtechnique") else "technique"
        tactics = ", ".join(t.get("tactics") or []) or "unspecified"
        platforms = ", ".join(t.get("platforms") or []) or "unspecified"
        desc = clean(t["description"], 1500)
        yield ex(f"What is MITRE ATT&CK {tid}?",
                 f"{tid} is the ATT&CK {kind} \"{name}\". Tactics: {tactics}. Platforms: {platforms}.\n\n{desc}")
        yield ex(f"Which ATT&CK technique ID is \"{name}\"?", f"\"{name}\" is {tid} (tactics: {tactics}).")
        yield ex(f"Which ATT&CK tactic does {tid} ({name}) belong to?", f"{tid} maps to: {tactics}.")
        m = d3.get(tid)
        if m and m.get("defend_techniques"):
            yield ex(f"What D3FEND countermeasures apply to {tid} ({name})?",
                     f"D3FEND techniques mapped to {tid} ({name}):\n" +
                     "\n".join(f"- {x}" for x in m["defend_techniques"]))
        a = atomic.get(tid)
        if a and a.get("tests"):
            lines = [f"- {x['name']}: {clean(x.get('description'), 300)}" for x in a["tests"][:6]]
            yield ex(f"Which Atomic Red Team tests exist for {tid} ({name}) and what do they simulate?",
                     f"Atomic Red Team has {a['test_count']} test(s) for {tid}:\n" + "\n".join(lines))


def d3fend_examples():
    for d in (load("d3fend/d3fend_techniques.json") or {}).get("techniques", []):
        if not d.get("definition"):
            continue
        extra = f" Tactic: {d['tactic']}." if d.get("tactic") else ""
        how = f"\n\nHow it works: {clean(d['how_it_works'], 800)}" if d.get("how_it_works") else ""
        yield ex(f"What is the D3FEND technique {d['label']} ({d['defend_id']})?",
                 f"{d['label']} ({d['defend_id']}).{extra} {clean(d['definition'], 800)}{how}")


def cwe_examples():
    for w in load("cwe/weaknesses.json") or []:
        if not w.get("description"):
            continue
        yield ex(f"What is {w['cwe_id']}?",
                 f"{w['cwe_id']} is \"{w['name']}\" ({w.get('abstraction', '-')}). {clean(w['description'], 1000)}")
        yield ex(f"Which CWE is \"{w['name']}\"?", f"\"{w['name']}\" is {w['cwe_id']}.")


def capec_examples():
    for c in load("capec/attack_patterns.json") or []:
        cid = c["capec_id"] if str(c["capec_id"]).startswith("CAPEC-") else f"CAPEC-{c['capec_id']}"
        yield ex(f"What is {cid}?",
                 f"{cid} is the attack pattern \"{c['name']}\" (likelihood of attack: "
                 f"{c.get('likelihood_of_attack') or '-'}, typical severity: {c.get('typical_severity') or '-'}). "
                 f"{clean(c['description'], 1200)}")


def cvss_line(metrics):
    for key, label in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                       ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        for m in metrics.get(key) or []:
            d = m.get("cvssData", {})
            sev = d.get("baseSeverity") or m.get("baseSeverity", "")
            return f"CVSS {label} base score {d.get('baseScore')} ({sev}), vector {d.get('vectorString', '')}"
    return None


def cwes_of(c):
    out = []
    for w in c.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in out:
                out.append(v)
    return out


def cve_examples(limit, rng):
    kev = {k["cve_id"]: k for k in (load("cisa_kev/kev_entries.json") or [])}
    epss = {e["cve_id"]: e for e in (load("epss/epss_scores.json") or {}).get("scores", [])}
    cwe_names = {w["cwe_id"]: w["name"] for w in (load("cwe/weaknesses.json") or [])}
    nvd = {}
    pages = sorted(glob.glob(str(DATA / "nvd" / "cve_page_*.json"))) + \
        sorted(glob.glob(str(DATA / "nvd_updates" / "*" / "cve_page_*.json")))
    for p in pages:
        for item in json.load(open(p)):
            c = item["cve"]
            if c.get("vulnStatus") in ("Rejected", "Awaiting Analysis", "Received"):
                continue
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            if not desc or desc.startswith("** REJECT"):
                continue
            old = nvd.get(c["id"])
            if old is None or c.get("lastModified", "") >= old["lastModified"]:
                nvd[c["id"]] = {"lastModified": c.get("lastModified", ""), "desc": desc,
                                "cvss": cvss_line(c.get("metrics") or {}), "cwes": cwes_of(c)}
    ids = [i for i in nvd if i not in kev]
    rng.shuffle(ids)
    chosen = [i for i in nvd if i in kev] + ids[:max(limit - len(kev), 0)]
    for cid in chosen:
        c, k, e = nvd[cid], kev.get(cid), epss.get(cid)
        parts = [f"{cid}: {clean(c['desc'], 900)}"]
        if c["cvss"]:
            parts.append(c["cvss"] + ".")
        if c["cwes"]:
            parts.append("Weakness: " + ", ".join(f"{w} ({cwe_names[w]})" if w in cwe_names else w
                                                  for w in c["cwes"]) + ".")
        if e:
            parts.append(f"EPSS: {e['epss']:.4f} (percentile {e['percentile']:.3f}).")
        parts.append(f"CISA KEV: yes, added {k['date_added']}; required action: {clean(k.get('required_action'), 300)}"
                     if k else "CISA KEV: not listed.")
        yield ex(f"Summarize {cid}: what is it, how severe, and which weakness is behind it?", "\n".join(parts))
        if c["cwes"]:
            yield ex(f"Which CWE classifies {cid}?",
                     f"{cid} is classified as " + ", ".join(
                         f"{w} ({cwe_names[w]})" if w in cwe_names else w for w in c["cwes"]) + ".")
        if k:
            yield ex(f"Is {cid} actively exploited? Should it be prioritised?",
                     f"Yes. {cid} ({k.get('vulnerability_name') or k['product']}) is in the CISA Known Exploited "
                     f"Vulnerabilities catalog (added {k['date_added']}; known ransomware use: "
                     f"{k.get('known_ransomware_campaign_use', 'Unknown')}). Required action: "
                     f"{clean(k.get('required_action'), 300)} Due date: {k.get('due_date', '-')}.")
    for cid, k in kev.items():
        if cid in nvd:
            continue
        yield ex(f"Is {cid} actively exploited?",
                 f"Yes. {cid} ({k.get('vulnerability_name') or k['product']}) is in the CISA KEV catalog "
                 f"(added {k['date_added']}). {clean(k.get('short_description'), 500)} "
                 f"Required action: {clean(k.get('required_action'), 300)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cve-limit", type=int, default=20000, help="Maks CVE non-KEV yang disampel (KEV selalu ikut)")
    ap.add_argument("--val-ratio", type=float, default=0.02)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", type=Path, default=DATA / "training")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    rows = []
    for gen in (attack_examples(), d3fend_examples(), cwe_examples(), capec_examples(),
                cve_examples(args.cve_limit, rng)):
        rows.extend(gen)
    rng.shuffle(rows)
    n_val = max(int(len(rows) * args.val_ratio), 1)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, part in (("val", rows[:n_val]), ("train", rows[n_val:])):
        with open(args.out / f"{name}.jsonl", "w") as f:
            for r in part:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"train {len(rows) - n_val}, val {n_val} -> {args.out}")


if __name__ == "__main__":
    main()
