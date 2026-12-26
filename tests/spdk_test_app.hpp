// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// An SPDK app on a thread of its own, for tests of the storage VM's SPDK
// parts (.kiro/specs/storage-vm-nvme/ tasks 7 and 8). No hugepages and no
// PCI (anonymous memory, IOVA as VA), so it runs unprivileged on a CI VM;
// SPDK's bdev_io pool is cut down to what a test needs; auto examine is
// off, as in the storage VM. A JSON config, when given, creates bdevs
// (malloc stand-in drives) before the tests run. One per process: DPDK
// initializes once.

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <random>
#include <string>
#include <thread>
#include <utility>

#include <unistd.h>

extern "C" {
#include <spdk/bdev.h>
#include <spdk/event.h>
#include <spdk/log.h>
#include <spdk/thread.h>
}

namespace ak::test {

class SpdkApp {
public:
    // `json_config`: SPDK subsystem config, or empty for none.
    explicit SpdkApp(std::string json_config = {}) {
        if (!json_config.empty()) {
            std::random_device rd;
            _config =
                std::filesystem::temp_directory_path() /
                ("ak-spdk-" + std::to_string(::getpid()) + "-" + std::to_string(rd()) + ".json");
            std::ofstream{_config} << json_config;
        }
        _thread = std::thread{[this] {
            spdk_app_opts opts{};
            spdk_app_opts_init(&opts, sizeof(opts));
            opts.name = "ak_spdk_test";
            opts.no_huge = true;
            opts.mem_size = 1024;  // MiB of anonymous memory: iobuf pools take most
            opts.no_pci = true;
            opts.rpc_addr = nullptr;
            opts.reactor_mask = "0x1";
            opts.print_level = SPDK_LOG_WARN;
            const std::string config = _config.string();
            if (!_config.empty()) {
                opts.json_config_file = config.c_str();
            }
            // SPDK's default bdev_io pool is sized for a storage server;
            // a test needs a few hundred.
            spdk_bdev_opts bopts{};
            spdk_bdev_get_opts(&bopts, sizeof(bopts));
            bopts.bdev_io_pool_size = 1024;
            bopts.bdev_io_cache_size = 64;
            // As the storage VM runs: no module reads a tenant's volume to
            // look for partition tables or RAID labels.
            bopts.bdev_auto_examine = false;
            static_cast<void>(spdk_bdev_set_opts(&bopts));
            static_cast<void>(spdk_app_start(&opts, started, this));
            if (!_ready) {
                _started.set_value(false);
            }
            spdk_app_fini();
        }};
        _ok = _started.get_future().get();
    }
    SpdkApp(const SpdkApp&) = delete;
    auto operator=(const SpdkApp&) -> SpdkApp& = delete;
    SpdkApp(SpdkApp&&) = delete;
    auto operator=(SpdkApp&&) -> SpdkApp& = delete;
    ~SpdkApp() {
        if (_ok) {
            run([] { spdk_app_stop(0); });
        }
        _thread.join();
        if (!_config.empty()) {
            std::error_code ec;
            std::filesystem::remove(_config, ec);
        }
    }

    [[nodiscard]] auto ok() const -> bool { return _ok; }

    // Runs `f` on the app thread and waits for it.
    auto run(std::move_only_function<void()> f) -> void {
        std::promise<void> done;
        auto fut = done.get_future();
        call([&f, &done] {
            f();
            done.set_value();
        });
        fut.wait();
    }

    // Runs `start(finish)` on the app thread; waits until finish(v) runs
    // (from any later callback on that thread) and returns v.
    template<typename T>
    auto await(std::move_only_function<void(std::move_only_function<void(T)>)> start) -> T {
        auto p = std::make_shared<std::promise<T>>();
        auto fut = p->get_future();
        call([&start, p] { start([p](T v) { p->set_value(std::move(v)); }); });
        BOOST_REQUIRE(fut.wait_for(std::chrono::seconds(20)) == std::future_status::ready);
        return fut.get();
    }

private:
    static auto started(void* arg) -> void {
        auto* self = static_cast<SpdkApp*>(arg);
        self->_app_thread = spdk_get_thread();
        self->_ready = true;
        self->_started.set_value(true);
    }

    auto call(std::move_only_function<void()> f) -> void {
        auto* heap = new std::move_only_function<void()>(std::move(f));
        BOOST_REQUIRE(spdk_thread_send_msg(
                          _app_thread,
                          [](void* arg) {
                              auto* fn = static_cast<std::move_only_function<void()>*>(arg);
                              (*fn)();
                              delete fn;
                          },
                          heap) == 0);
    }

    std::filesystem::path _config;
    std::thread _thread;
    std::promise<bool> _started;
    bool _ready{false};
    bool _ok{false};
    spdk_thread* _app_thread{nullptr};
};

}  // namespace ak::test
