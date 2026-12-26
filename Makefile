.PHONY: up down logs test compile

up:
	cp -n .env.example .env || true
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f backend

compile:
	python3 -m compileall -q backend/app backend/tests

test:
	cd backend && python3 -m pytest -v
  
