CREATE TABLE `custom_rules` (
	`id` text PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`title` text NOT NULL,
	`definition` text NOT NULL,
	`enabled` integer DEFAULT 0 NOT NULL,
	`created_at` text NOT NULL,
	`updated_at` text NOT NULL,
	`tested_at` text,
	`result` text
);
--> statement-breakpoint
CREATE INDEX `custom_rules_owner` ON `custom_rules` (`owner`);--> statement-breakpoint
ALTER TABLE `events` ADD `country` text DEFAULT '' NOT NULL;--> statement-breakpoint
ALTER TABLE `events` ADD `domain` text DEFAULT '' NOT NULL;