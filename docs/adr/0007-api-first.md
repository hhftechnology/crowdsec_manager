# 0007. The API description comes first

Status: our call. Approved with the whole design on 1 January 2027.

## Why
The web app, a future phone app and scripts need the same features.

## Decision
`api/openapi.yaml` is the source. Server code and TypeScript types are generated from it. The web app uses nothing else.

## Not chosen
Describe the API from the code (always late). GraphQL (heavier, harder to limit).

## What follows
A route without a description or a role fails the checks.
