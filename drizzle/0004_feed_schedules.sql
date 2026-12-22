CREATE TABLE `feed_schedules` (
	`owner` text NOT NULL,
	`source` text NOT NULL,
	`enabled` integer DEFAULT 0 NOT NULL,
	`next_at` text NOT NULL,
	`attempted_at` text,
	`succeeded_at` text,
	`failures` integer DEFAULT 0 NOT NULL,
	`error` text,
	PRIMARY KEY(`owner`, `source`)
);
