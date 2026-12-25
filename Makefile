.PHONY: init preflight plan apply check test

init:
	terraform -chdir=terraform init

# What would break if hardening were applied. Changes nothing.
preflight:
	python3 scripts/harden.py preflight

# Changes nothing.
plan: init
	terraform -chdir=terraform plan
	python3 scripts/harden.py apply --dry-run

# Changes live repository settings. Terraform asks before it applies.
apply: init
	terraform -chdir=terraform apply
	python3 scripts/harden.py apply

# Changes nothing. Needs the same token as apply to see everything.
check:
	python3 scripts/harden.py check

test:
	terraform fmt -check -recursive terraform
	python3 scripts/harden.py validate
	python3 -m unittest discover -s tests -v
