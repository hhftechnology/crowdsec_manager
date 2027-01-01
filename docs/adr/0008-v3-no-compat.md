# 0008. No support for older versions

Status: decided by the owner. Approved with the whole design on 1 January 2027.

## Why
Carrying old routes, settings and data formats would freeze today's problems and double the tests.

## Decision
v3 is a fresh install with a new API. It reads no v2 database, backup or setting, and has no code for old phone apps. The phone app is rebuilt after the API is stable. Every package starts at its newest release ([packages](../packages.md)).

## Not chosen
Support both (double the tests and risk). Import v2 data once (code that is used for a week and kept for years).

## What follows
v2 gets no more releases, security fixes included ([0019](0019-clean-start.md)). People set v3 up again, which the wizard does in minutes. Bans, allowlists and rules stay, because CrowdSec holds them. The manager's own history, schedules and settings from v2 are lost, and the release notes say so first.
