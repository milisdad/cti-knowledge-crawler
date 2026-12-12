#!/usr/bin/env python3
"""QLoRA fine-tuning Gemma pada dataset hasil build_dataset.py (muat di GPU 12 GB).

Loss dihitung hanya pada jawaban asisten. Adapter LoRA disimpan di --out.
"""
import argparse
import json
import random
from pathlib import Path

import torch
from peft import LoraConfig, get_peft_model
from transformers import (AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig,
                          Trainer, TrainingArguments)

ap = argparse.ArgumentParser()
ap.add_argument("--base", default="unsloth/gemma-4-12b-it")
ap.add_argument("--data", type=Path, default=Path(__file__).resolve().parent.parent / "data" / "training")
ap.add_argument("--out", type=Path, default=Path.home() / "cti-train" / "adapter")
ap.add_argument("--max-len", type=int, default=512)
ap.add_argument("--epochs", type=float, default=1.0)
ap.add_argument("--lr", type=float, default=1e-4)
ap.add_argument("--rank", type=int, default=16)
ap.add_argument("--grad-accum", type=int, default=16)
ap.add_argument("--max-steps", type=int, default=-1, help="Untuk uji cepat")
ap.add_argument("--limit", type=int, default=0, help="Batasi jumlah contoh train (uji cepat)")
args = ap.parse_args()

tok = AutoTokenizer.from_pretrained(args.base)


def build(path, limit=0):
    rows = [json.loads(l) for l in open(path)]
    if limit:
        random.Random(0).shuffle(rows)
        rows = rows[:limit]
    out = []
    for r in rows:
        m = r["messages"]
        prompt = tok.apply_chat_template(m[:-1], tokenize=False, add_generation_prompt=True)
        # Template Gemma 4 menambah blok thought kosong pada generation prompt, jadi jawaban
        # ditempel ke prompt inferensi itu (format yang sama dengan saat dipakai).
        full = prompt + m[-1]["content"] + tok.eos_token
        p_ids = tok(prompt, add_special_tokens=False)["input_ids"]
        f_ids = tok(full, add_special_tokens=False)["input_ids"][:args.max_len]
        labels = ([-100] * len(p_ids) + f_ids[len(p_ids):])[:len(f_ids)]
        if any(l != -100 for l in labels):
            out.append({"input_ids": f_ids, "labels": labels})
    return out


def collate(batch):
    n = max(len(b["input_ids"]) for b in batch)
    pad = tok.pad_token_id
    ids = torch.tensor([b["input_ids"] + [pad] * (n - len(b["input_ids"])) for b in batch])
    lab = torch.tensor([b["labels"] + [-100] * (n - len(b["labels"])) for b in batch])
    att = torch.tensor([[1] * len(b["input_ids"]) + [0] * (n - len(b["input_ids"])) for b in batch])
    return {"input_ids": ids, "labels": lab, "attention_mask": att}


train = build(args.data / "train.jsonl", args.limit)
val = build(args.data / "val.jsonl", 100)
print(f"train {len(train)}, val {len(val)}; contoh:\n{tok.decode(train[0]['input_ids'])}\n", flush=True)

model = AutoModelForCausalLM.from_pretrained(
    args.base, device_map={"": 0}, dtype=torch.bfloat16, low_cpu_mem_usage=True,
    quantization_config=BitsAndBytesConfig(
        load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.bfloat16))
# prepare_model_for_kbit_training meng-upcast embedding/lm_head (vocab 262k) ke fp32 dan menghabiskan VRAM
model.config.use_cache = False
model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
model.enable_input_require_grads()
model = get_peft_model(model, LoraConfig(
    r=args.rank, lora_alpha=args.rank * 2, lora_dropout=0.05, task_type="CAUSAL_LM",
    target_modules=r".*language_model.*\.(q_proj|k_proj|v_proj|o_proj|gate_proj|up_proj|down_proj)"))
model.print_trainable_parameters()

Trainer(
    model=model, train_dataset=train, eval_dataset=val, data_collator=collate,
    args=TrainingArguments(
        output_dir=str(args.out), per_device_train_batch_size=1, per_device_eval_batch_size=1,
        gradient_accumulation_steps=args.grad_accum, num_train_epochs=args.epochs,
        max_steps=args.max_steps, learning_rate=args.lr, lr_scheduler_type="cosine",
        warmup_steps=0.03, bf16=True, logging_steps=10, eval_strategy="steps", eval_steps=150,
        save_strategy="steps", save_steps=150, save_total_limit=2, optim="paged_adamw_8bit",
        gradient_checkpointing=True, report_to="none",
        remove_unused_columns=False),
).train(resume_from_checkpoint=any(args.out.glob("checkpoint-*")))
model.save_pretrained(args.out / "final")
tok.save_pretrained(args.out / "final")
print("adapter tersimpan di", args.out / "final")
