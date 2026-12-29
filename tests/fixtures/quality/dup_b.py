def compute_summary(records):
    """Compute a summary across a list of records.

    This block is intentionally duplicated in dup_a.py to let the duplicate-code
    detector find a cross-file duplicate.
    """
    total = 0
    count = 0
    for record in records:
        value = record.get("value", 0)
        total += value
        count += 1
    average = total / count if count else 0
    return {"total": total, "count": count, "average": average}
