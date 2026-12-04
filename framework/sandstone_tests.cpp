/*
 * Copyright 2024 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <fnmatch.h>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "sandstone_p.h"
#include "sandstone_tests.h"
#include "sandstone_chrono.h"

/* Special tests that apply regardless of which device backend was built
 * (as opposed to postexec_tests_for_device(), which is backend-specific).
 * Tests run very last, after device-specific tests, in the order they
 * are appended. */
static std::vector<struct test*> postexec_tests_common()
{
    std::vector<struct test*> tests;
#if defined(__linux__) && defined(__x86_64__)
    tests.push_back(&_test_smi_count);
#endif
    tests.push_back(&_test_mce_check);
    return tests;
}

void SandstoneTestSet::load_all_tests()
{
    std::span<struct test> known_tests = test_source();

    auto add_to_all_group_map = [&](struct test &t) {
        if (SandstoneConfig::RestrictedCommandLine)
            return;
        // only populate all_group_map if we're parsing command-line
        for (auto ptr = t.groups; ptr && *ptr; ++ptr) {
            all_group_map[(*ptr)->id].push_back(&t);
        }
    };

    std::vector<struct test *> ordered_tests;
    ordered_tests.reserve(known_tests.size());
    for (struct test &t : known_tests)
        ordered_tests.push_back(&t);

    if (is_selftest()) {
        // Self-tests from the "selftest" section can be reordered when compiler
        // optimization is enabled (behavior varies from compiler to compiler).
        // On the other hand, the self-test plumbing in bats expects them to
        // execute in the order of definition.
        // To restore the order, the selftests are automatically numbered using
        // the __COUNTER__ macro, with values intermittently stored as the short_id.
        // Here we sort the selftests and assign them a standard short ID.
        std::stable_sort(ordered_tests.begin(), ordered_tests.end(),
                          [](struct test *a, struct test *b) {
                              return a->shortid < b->shortid;
                          });
    }

    for (struct test *t : ordered_tests) {
        all_tests.push_back(t);
        if (is_selftest()) {
            // self tests don't have hardcoded test IDs, so add them now
            t->shortid = std::hash<std::string_view>()(t->id) & 0xffffff;
        }
        add_to_all_group_map(*t);
    }

    /* add "special" tests */
    postexec_tests = postexec_tests_for_device();
    for (struct test *t : postexec_tests_common())
        postexec_tests.push_back(t);
    for (struct test *t : postexec_tests) {
        add_to_all_group_map(*t);
    }
}

/* Looks up a name or a pattern among all "known" tests. Returns all the
 * matching results, empty vector if nothing matches. */
std::vector<struct test *> SandstoneTestSet::lookup(const char *name)
{
    std::vector<struct test*> res;
    if (!name || !strlen(name)) return res;
    if (strchr(name, '*')) { /* if it has an asterisk, it's a glob, so expand it. */
        for (struct test *t : all_tests) {
            if (t->quality_level >= sApp->requested_quality && !fnmatch(name, t->id, 0))
                res.push_back(t);
        }
    } else if (name[0] == '@') { /* it's a group name */
        const char *group_name = name + 1;
        auto it = all_group_map.find(group_name);
        if (it != all_group_map.end()) {
            for (auto test : it->second) {
                if ((test->flags & test_is_optional) && !sApp->include_optional)
                    continue;
                res.push_back(test);
            }
        }
    } else {
        for (struct test *t : all_tests) {
            if (!strcmp(t->id, name)) {
                return {t};
            }
        }
        for (struct test *t : postexec_tests) {
            if (!strcmp(t->id, name)) {
                return {t};
            }
        }
    }
    return res;
}

SandstoneTestSet::SandstoneTestSet(struct test_set_cfg cfg, unsigned int flags)
    : cfg(cfg), flags(flags)
{
    load_all_tests(); /* initialize the catalog */
    if (!(flags & enable_all_tests)) return;

    // Iterate all_tests (populated by load_all_tests(), already restored to
    // declaration order for self-tests) rather than test_source() directly,
    // so --list-tests/--list-group-members/full-catalog mode agree with the
    // rest of the test set.
    for (struct test *test : all_tests) {
        if ((test->flags & test_is_optional) && !sApp->include_optional)
            continue;
        if (test->quality_level < sApp->requested_quality)
            continue;
        struct test_cfg_info ti;
        ti.status = test_cfg_info::enabled;
        ti.test = test;
        test_set.push_back(test);
    }
};

struct test_cfg_info SandstoneTestSet::add(test_cfg_info t)
{
    struct test_cfg_info &ti = test_set.emplace_back(t);
    // ensure it's enabled
    ti.status = test_cfg_info::enabled;
    return ti;
}

std::vector<struct test_cfg_info> SandstoneTestSet::add(const char *name)
{
    if (SandstoneConfig::RestrictedCommandLine) {
        assert(false && "There is no --enable command-line option");
        __builtin_unreachable();
    }
    std::vector<struct test_cfg_info> res;
    std::vector<struct test *> tests = lookup(name);
    for (auto t : tests) {
        struct test_cfg_info ti = add(t);
        res.push_back(ti);
    }
    return res;
}

/// Returns the number of tests that were removed from the test list, which may
/// be zero.
int SandstoneTestSet::remove(const struct test *test)
{
    auto it = std::remove_if(test_set.begin(), test_set.end(), [&](const test_cfg_info &ti) {
        return ti.test == test;
    });
    int count = test_set.end() - it;
    test_set.erase(it, test_set.end());
    return count;
}

/// Returns the number of tests that were removed from the test list, which may
/// be zero if the test is valid but did not match. An unmatched "*" is a no-op;
/// other names or patterns that match nothing return -1.
int SandstoneTestSet::remove(const char *name)
{
    if (SandstoneConfig::RestrictedCommandLine) {
        assert(false && "There is no --disable command-line option");
        __builtin_unreachable();
    }

    std::vector tests = lookup(name);
    if (tests.size() == 0)
        return name && !strcmp(name, "*") ? 0 : -1;

    int res = 0;
    for (auto t : tests) {
        res += remove(t);
    }
    return res;
}

static inline bool is_ignored(char c) {
    switch (c) {
        case ' ':
        case '\t':
            return true;
        default:
            return false;
    }
}

enum line_type {
    LT_VALID_TEST,
    LT_TEST_NOT_FOUND,
    LT_SYNTAX_ERROR,
    LT_EMPTY,
};

static line_type parse_test_list_line(std::string line, SandstoneTestSet *test_set, struct test_cfg_info &ti)
{
    std::vector<std::string> tokens;
    auto it = line.begin();
    while (it != line.end() && is_ignored(*it)) ++it;
    if (it == line.end() || *it == '#') return LT_EMPTY;
    auto name = it;
    while (it != line.end() && !is_ignored(*it) && *it != ':' && *it != '#') ++it;
    if (it == name) return LT_SYNTAX_ERROR;
    tokens.emplace_back(name, it);
    while (it != line.end() && is_ignored(*it)) ++it;
    bool duration = it != line.end() && *it == ':';
    if (duration) ++it;
    for (;;) {
        while (it != line.end() && is_ignored(*it)) ++it;
        if (it == line.end() || *it == '#') break;
        auto cit = it;
        while (cit != line.end() && *cit != '#' && !is_ignored(*cit)) ++cit;
        tokens.emplace_back(it, cit);
        if (tokens.size() > 5) return LT_SYNTAX_ERROR;
        it = cit;
    }
    // A standalone name followed by a bare colon keeps the default duration.
    duration &= tokens.size() > 1;
    size_t fields = duration ? 2 : 1;
    if (tokens.size() != fields && tokens.size() != fields + 2 && tokens.size() != fields + 3)
        return LT_SYNTAX_ERROR;
    if (duration && tokens[1].find_first_of("=:") != std::string::npos)
        return LT_SYNTAX_ERROR;
    if (tokens.size() > fields) {
        auto reference = std::make_shared<SandstoneCrossCheck::ReplayReference>();
        if (!tokens[fields].starts_with("seed=") || tokens[fields].size() == 5
                || !tokens[fields + 1].starts_with("in=")
                || !SandstoneCrossCheck::decode_digest(std::string_view(tokens[fields + 1]).substr(3), reference->input))
            return LT_SYNTAX_ERROR;
        if (tokens.size() == fields + 3) {
            std::string_view output = tokens[fields + 2];
            if (!output.starts_with("out=")
                    || !SandstoneCrossCheck::decode_digest(output.substr(4), reference->output.emplace()))
                return LT_SYNTAX_ERROR;
        }
        reference->seed = tokens[fields].substr(5);
        ti.replay = std::move(reference);
    }
    SandstoneTestSet::TestSet set = test_set->lookup(tokens[0].c_str());
    if (!set.size()) return LT_TEST_NOT_FOUND;
    if (set.size() != 1) return LT_SYNTAX_ERROR; /* Artificially do not allow specifying wildcards or groups in the list file. */
    ti.test = set[0];
    if (duration && strcasecmp(tokens[1].c_str(), "default") != 0)
        ti.duration = string_to_millisecs(tokens[1]);
    return LT_VALID_TEST;
}

static std::vector<struct test_cfg_info> load_test_list(std::ifstream &fstream, SandstoneTestSet *test_set, bool ignore_unknown_tests, std::vector<std::string> &errors)
{
    std::vector<struct test_cfg_info> res;
    std::string line;
    bool error = false;
    int lineno = 1;
    while (std::getline(fstream, line)) {
        struct test_cfg_info ti;
        switch (parse_test_list_line(line, test_set, ti)) {
            case LT_VALID_TEST:
                res.push_back(ti);
                break;
            case LT_SYNTAX_ERROR:
            {
                std::stringstream msg_strm;
                msg_strm <<  "Syntax error: line " << lineno << ": " << line;
                errors.push_back(msg_strm.str());
                error = true;
                break;
            }
            case LT_EMPTY:
                break;
            case LT_TEST_NOT_FOUND:
                if (!ignore_unknown_tests) {
                    std::stringstream msg_strm;
                    msg_strm << "Unknown test:  " << line;
                    errors.push_back(msg_strm.str());
                    error = true;
                }
                break;
        }
        ++lineno;
    }
    if (error) {
        res.clear();
    }
    return res;
}

std::vector<struct test_cfg_info> SandstoneTestSet::add_test_list(const char *fname, std::vector<std::string> &errors)
{
    if (SandstoneConfig::RestrictedCommandLine) {
        assert(false && "There is no --test-list-name command-line option");
        __builtin_unreachable();
    }

    std::ifstream list_file(fname, std::ios_base::in);
    if (!list_file) {
        errors.push_back(strerror(errno));
        return {};
    }
    std::vector<struct test_cfg_info> entries = load_test_list(list_file, this, cfg.ignore_unknown_tests, errors);
    if (!errors.empty()) return {};
    if (test_set.empty()) {
        test_set = entries;
    } else {
        test_set.reserve(test_set.capacity() + entries.size());
        for (auto e : entries) {
            test_set.push_back(e);
        }
    }
    return entries;
}

std::vector<struct test_cfg_info> SandstoneTestSet::add_builtin_test_list(const char *name, std::vector<std::string> &errors) {
    std::vector<struct test_cfg_info> res;
    BuiltinTestSet builtin = get_builtin_test_set(name);
    if (!builtin.tests) {
        std::stringstream msg_strm;
        msg_strm << "Builtin test list '" << name << "' does not contain any tests.";
        errors.push_back(msg_strm.str());
        return res;
    }
    for (auto t : *builtin.tests) {
        res.push_back(add(t));
        test_set.push_back(t);
    }
    return res;
}
