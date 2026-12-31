"""One-time migration script to hash any plaintext user.password values with bcrypt.

Usage:
    python scripts/hash_plaintext_passwords.py           # dry-run (no DB writes)
    python scripts/hash_plaintext_passwords.py --apply   # hash plaintext passwords in MongoDB

Never prints passwords or password hashes.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from dotenv import load_dotenv
from pymongo import MongoClient

from shared.security.password import hash_password, is_hashed_password


def main():
    parser = argparse.ArgumentParser(description="Hash plaintext user.password entries in MongoDB.")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write bcrypt hashes to MongoDB (default is dry-run).",
    )
    args = parser.parse_args()

    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    load_dotenv(os.path.join(project_root, ".env"))

    mongo_url = os.environ.get("MONGODB_URL")
    db_name = os.environ.get("MONGODB_DATABASE")
    if not mongo_url or not db_name:
        print("ERROR: MONGODB_URL and MONGODB_DATABASE must be set.", file=sys.stderr)
        sys.exit(1)

    client = MongoClient(mongo_url, serverSelectionTimeoutMS=5000)
    db = client[db_name]
    tenants = {
        str(doc["_id"]): doc.get("company_slug") or doc.get("company_code")
        for doc in db.tenants.find({}, {"company_slug": 1, "company_code": 1})
    }

    candidates = []
    for user in db.users.find({}, {"username": 1, "tenant_id": 1, "password": 1}):
        stored = user.get("password")
        if not stored or not isinstance(stored, str):
            continue
        if is_hashed_password(stored):
            continue
        candidates.append(user)

    mode = "APPLY" if args.apply else "DRY-RUN"
    print(f"[{mode}] Database: {db_name} | Plaintext user.password records found: {len(candidates)}")

    updated = 0
    for user in candidates:
        company = tenants.get(str(user.get("tenant_id")), "unknown")
        username = user.get("username")
        if args.apply:
            new_hash = hash_password(user["password"])
            result = db.users.update_one(
                {"_id": user["_id"], "password": user["password"]},
                {"$set": {"password": new_hash}},
            )
            if result.modified_count == 1:
                updated += 1
                print(f"  [HASHED] company={company} username={username}")
            else:
                print(f"  [SKIPPED-CHANGED] company={company} username={username}")
        else:
            print(f"  [WOULD-HASH] company={company} username={username}")

    if args.apply:
        print(f"Done. Successfully hashed {updated}/{len(candidates)} record(s).")
    else:
        print("Dry-run complete. Re-run with --apply to update MongoDB.")


if __name__ == "__main__":
    main()
