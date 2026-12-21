CREATE TABLE `alerts` (
	`id` text PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`event_id` text NOT NULL,
	`created_at` text NOT NULL,
	`title` text NOT NULL,
	`severity` text NOT NULL,
	`risk` integer NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`evidence` text NOT NULL,
	`techniques` text NOT NULL,
	`summary` text NOT NULL,
	`case_id` text
);
--> statement-breakpoint
CREATE INDEX `alerts_owner_created` ON `alerts` (`owner`,`created_at`);--> statement-breakpoint
CREATE UNIQUE INDEX `alerts_event` ON `alerts` (`owner`,`event_id`);--> statement-breakpoint
CREATE TABLE `audit` (
	`id` text PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`timestamp` text NOT NULL,
	`action` text NOT NULL,
	`detail` text NOT NULL
);
--> statement-breakpoint
CREATE INDEX `audit_owner_time` ON `audit` (`owner`,`timestamp`);--> statement-breakpoint
CREATE TABLE `benchmarks` (
	`id` text PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`timestamp` text NOT NULL,
	`dataset` text NOT NULL,
	`result` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `cases` (
	`id` text PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`title` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`severity` text NOT NULL,
	`description` text NOT NULL,
	`notes` text DEFAULT '[]' NOT NULL,
	`created_at` text NOT NULL,
	`updated_at` text NOT NULL
);
--> statement-breakpoint
CREATE INDEX `cases_owner` ON `cases` (`owner`);--> statement-breakpoint
CREATE TABLE `events` (
	`id` text PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`received_at` text NOT NULL,
	`timestamp` text NOT NULL,
	`source` text NOT NULL,
	`host` text NOT NULL,
	`user` text NOT NULL,
	`action` text NOT NULL,
	`outcome` text NOT NULL,
	`src_ip` text NOT NULL,
	`dst_ip` text NOT NULL,
	`process` text NOT NULL,
	`command` text NOT NULL,
	`message` text NOT NULL,
	`raw` text NOT NULL,
	`sample` integer DEFAULT 0 NOT NULL,
	`risk` integer NOT NULL,
	`severity` text NOT NULL,
	`techniques` text NOT NULL,
	`evidence` text NOT NULL,
	`idempotency` text
);
--> statement-breakpoint
CREATE INDEX `events_owner_time` ON `events` (`owner`,`timestamp`);--> statement-breakpoint
CREATE UNIQUE INDEX `events_idempotency` ON `events` (`owner`,`idempotency`);--> statement-breakpoint
CREATE TABLE `indicators` (
	`id` text PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`value` text NOT NULL,
	`type` text NOT NULL,
	`note` text NOT NULL,
	`created_at` text NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `indicator_owner_value` ON `indicators` (`owner`,`value`);--> statement-breakpoint
CREATE TABLE `api_tokens` (
	`id` text PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`name` text NOT NULL,
	`hash` text NOT NULL,
	`created_at` text NOT NULL,
	`last_used` text,
	`revoked` integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `tokens_hash` ON `api_tokens` (`hash`);