CREATE TABLE `request_windows` (
	`bucket` text PRIMARY KEY NOT NULL,
	`minute` integer NOT NULL,
	`hits` integer NOT NULL
);
--> statement-breakpoint
ALTER TABLE `audit` ADD `actor` text;--> statement-breakpoint
ALTER TABLE `audit` ADD `signature` text;--> statement-breakpoint
ALTER TABLE `cases` ADD `tasks` text DEFAULT '[]' NOT NULL;--> statement-breakpoint
ALTER TABLE `cases` ADD `sample` integer;