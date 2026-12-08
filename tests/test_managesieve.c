/*
 * LBBS -- The Lightweight Bulletin Board System
 *
 * Copyright (C) 2026, Naveen Albert
 *
 * Naveen Albert <bbs@phreaknet.org>
 *
 * This program is free software, distributed under the terms of
 * the GNU General Public License Version 2. See the LICENSE file
 * at the top of the source tree.
 */

/*! \file
 *
 * \brief ManageSieve Protocol Tests
 *
 * \author Naveen Albert <bbs@phreaknet.org>
 */

#include "test.h"

#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <sys/stat.h>

static int pre(void)
{
	test_preload_module("mod_auth_static.so");
	test_preload_module("mod_mail.so");
	test_load_module("mod_sieve.so");
	test_load_module("net_smtp.so");
	test_load_module("net_sieve.so");

	TEST_ADD_CONFIG("transfers.conf");
	TEST_ADD_CONFIG("mod_mail.conf");
	TEST_ADD_CONFIG("net_smtp.conf");

	TEST_RESET_MKDIR(TEST_MAIL_DIR);
	TEST_RESET_MKDIR(TEST_TRANSFER_DIR);
	TEST_MKDIR(TEST_MAIL_DIR "/1");
	/* Sieve scripts go in the home directory, but the symlink itself to the active script goes in the maildir.
	 * We're just putting an actual file instead of a symlink there, but that's fine. */
	TEST_ADD_CONFIG_INTO_DIR(".sieve", TEST_MAIL_DIR "/1");
	return 0;
}

static int run(void)
{
	int clientfd;
	int res = -1;

	clientfd = test_make_socket(4190);
	REQUIRE_FD(clientfd);

	CLIENT_EXPECT(clientfd, "fileinto"); /* Part of CAPABILITY response */

	SWRITE(clientfd, "CAPABILITY" ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "OK");

	SWRITE(clientfd, "AUTHENTICATE PLAIN " TEST_SASL ENDL);
	CLIENT_EXPECT(clientfd, "OK");

	SWRITE(clientfd, "LISTSCRIPTS" ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "OK");

	SWRITE(clientfd, "GETSCRIPT foobar" ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "NO (NONEXISTENT)");

	SWRITE(clientfd, "PUTSCRIPT foobar {7+}" ENDL);
	SWRITE(clientfd, "keep;" ENDL);
	SWRITE(clientfd, ENDL);
	CLIENT_EXPECT(clientfd, "OK");

	SWRITE(clientfd, "LISTSCRIPTS" ENDL);
	CLIENT_EXPECT(clientfd, "foobar");

	SWRITE(clientfd, "SETACTIVE foobar" ENDL);
	CLIENT_EXPECT(clientfd, "OK");

	SWRITE(clientfd, "LISTSCRIPTS" ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "\"foobar\" ACTIVE");

	SWRITE(clientfd, "CAPABILITY" ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "OK"); /* Synchronize so we can read line by line */

	SWRITE(clientfd, "GETSCRIPT foobar" ENDL);
	CLIENT_EXPECT(clientfd, "{7}");

	SWRITE(clientfd, "GETSCRIPT foobar" ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "keep;");

	SWRITE(clientfd, "SETACTIVE \"\"" ENDL); /* Deactivate scripts */
	CLIENT_EXPECT_EVENTUALLY(clientfd, "OK");

	SWRITE(clientfd, "LISTSCRIPTS" ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "\"foobar\"" ENDL); /* should no longer be active */

	SWRITE(clientfd, "LOGOUT" ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "OK");

	res = 0;

cleanup:
	close(clientfd);
	return res;
}

TEST_MODULE_INFO_STANDARD("ManageSieve Tests");
