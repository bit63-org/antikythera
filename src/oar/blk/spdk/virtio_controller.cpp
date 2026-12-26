// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/virtio_controller.hpp"

#include <cerrno>
#include <utility>

#include "oar/blk/spdk/spdk_vfu.hpp"

namespace ak::oar::blk::spdk {

auto VirtioController::create(const VirtioParams& params)
    -> std::expected<std::unique_ptr<VirtioController>, int> {
    if (params.name.empty() || params.bdev_name.empty()) {
        return std::unexpected(-EINVAL);
    }
    spdk_vfu_endpoint_opts opts{};
    spdk_vfu_endpoint_opts_init(&opts, sizeof(opts));
    opts.vsock_port = params.vsock_port;
    opts.bar4_file = params.bar4_file.empty() ? nullptr : params.bar4_file.c_str();
    opts.dma_windows = params.dma_windows;
    opts.irq_notify_fd = params.notify_fd;
    opts.irq_notify_controller = params.notify_controller;
    const int rc =
        spdk_vfu_virtio_blk_create(params.name.c_str(), nullptr, params.bdev_name.c_str(),
                                   params.queues, params.queue_size, &opts);
    if (rc != 0) {
        return std::unexpected(rc < 0 ? rc : -rc);
    }
    return std::unique_ptr<VirtioController>{new VirtioController(params.name)};
}

namespace {

extern "C" void deleted(void* arg) {
    std::unique_ptr<std::move_only_function<void()>> done{
        static_cast<std::move_only_function<void()>*>(arg)};
    (*done)();
}

}  // namespace

auto VirtioController::destroy(std::unique_ptr<VirtioController> controller,
                               std::move_only_function<void()> done) -> void {
    if (!controller) {
        done();
        return;
    }
    auto* d = new std::move_only_function<void()>(std::move(done));
    controller->_deleted = true;
    if (spdk_vfu_delete_endpoint_ext(controller->_name.c_str(), &deleted, d) != 0) {
        deleted(d);  // already gone
    }
}

VirtioController::~VirtioController() {
    if (!_deleted) {
        static_cast<void>(spdk_vfu_delete_endpoint(_name.c_str()));
    }
}

}  // namespace ak::oar::blk::spdk
