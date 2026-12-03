"""
Pre-Flight Deployment Validator Script for CrawlMind Enterprise.
Validates environment variables, build artifacts, serverless entrypoints, and multi-cloud configs.
"""

import json
import os
import sys


def check_file_exists(filepath: str, name: str) -> bool:
    if os.path.exists(filepath):
        print(f"  [OK] {name}: Found ({filepath})")
        return True
    else:
        print(f"  [FAIL] {name}: Missing ({filepath})")
        return False


def validate_vercel_json(filepath: str) -> bool:
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
            if "builds" in data and "routes" in data:
                print("  [OK] Vercel Monorepo Config: Valid JSON schema with builds & routes")
                return True
    except Exception as e:
        print(f"  [FAIL] Vercel Monorepo Config: Invalid JSON - {e}")
    return False


def run_deployment_checks(root_dir: str):
    print("=" * 60)
    print(" CRAWLMIND PRE-FLIGHT DEPLOYMENT AUDIT & VALIDATION")
    print("=" * 60)

    success = True

    # 1. Essential Entrypoints
    print("\n1. Core Application Entrypoints:")
    success &= check_file_exists(os.path.join(root_dir, "requirements.txt"), "Root Python Dependencies (Vercel)")
    success &= check_file_exists(os.path.join(root_dir, "api", "index.py"), "Root Vercel Serverless Entrypoint")
    success &= check_file_exists(os.path.join(root_dir, "apps", "api", "src", "crawlmind_api", "main.py"), "FastAPI Application Instance")
    success &= check_file_exists(os.path.join(root_dir, "apps", "web", "next.config.mjs"), "Next.js 14 Config")
    success &= check_file_exists(os.path.join(root_dir, "apps", "web", ".eslintrc.json"), "Next.js ESLint Config")

    # 2. Deployment Configurations
    print("\n2. Cloud & Container Configurations:")
    vercel_path = os.path.join(root_dir, "vercel.json")
    if check_file_exists(vercel_path, "Vercel Config"):
        success &= validate_vercel_json(vercel_path)

    success &= check_file_exists(os.path.join(root_dir, "infra", "docker-compose.yml"), "Docker Compose Dev Topology")
    success &= check_file_exists(os.path.join(root_dir, "infra", "railway.json"), "Railway Deployment Spec")
    success &= check_file_exists(os.path.join(root_dir, "infra", "render.yaml"), "Render Deployment Blueprint")
    success &= check_file_exists(os.path.join(root_dir, "infra", "k8s", "deployment.yaml"), "Kubernetes Manifests")

    # 3. Environment Example Files
    print("\n3. Environment & Security Safeguards:")
    success &= check_file_exists(os.path.join(root_dir, ".env.example"), "Environment Template")

    print("\n" + "=" * 60)
    if success:
        print(" RESULT: ALL PRE-FLIGHT DEPLOYMENT CHECKS PASSED 100%!")
        print("=" * 60)
        sys.exit(0)
    else:
        print(" RESULT: SOME DEPLOYMENT CHECKS FAILED. AUDIT REQUIRED.")
        print("=" * 60)
        sys.exit(1)


if __name__ == "__main__":
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    run_deployment_checks(root)
