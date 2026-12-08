/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <memory>

struct RandomEngineWrapper;
struct RandomEngineDeleter { void operator()(RandomEngineWrapper *) const; };
using RandomEnginePtr = std::unique_ptr<RandomEngineWrapper, RandomEngineDeleter>;

enum class RandomSeedResult { Success, Invalid, Unavailable };
