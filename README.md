# DockGuard AI

Student project: automated security review of source code, Dockerfiles and Docker images before publication to Docker Hub using GitHub Actions.

## Current scope (Day 3)

A minimal Flask demo app. Security scanners, policy enforcement, AI Agent and CI/CD integration are planned, not implemented yet.

## Run with Docker

```sh
docker build -t dockguard-demo:v1 .
docker run -d -p 127.0.0.1:5000:5000 --name dockguard-demo dockguard-demo:v1
```

Open http://localhost:5000/ or http://localhost:5000/health.

| Endpoint | Method | Expected JSON |
| --- | --- | --- |
| `/` | GET | `{"message":"Hello DockGuard AI"}` |
| `/health` | GET | `{"status":"healthy"}` |

Stop and remove the demo container:

```sh
docker stop dockguard-demo
docker rm dockguard-demo
```

This app uses Flask's development server for local demonstrations only. It is not a production deployment. The health endpoint only checks that the application responds.
