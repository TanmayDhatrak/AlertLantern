ALTER TABLE `events` ADD `parent` text DEFAULT '' NOT NULL;--> statement-breakpoint
ALTER TABLE `events` ADD `process_id` text DEFAULT '' NOT NULL;--> statement-breakpoint
ALTER TABLE `events` ADD `parent_id` text DEFAULT '' NOT NULL;--> statement-breakpoint
CREATE INDEX `events_owner_process` ON `events` (`owner`,`process_id`);