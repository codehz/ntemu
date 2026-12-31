#pragma once
#include "cm_rpc.hpp"
#include "object.hpp"

namespace nt::roots {
const std::string& trust_profile();
NTSTATUS open(const cm::Request& req, const Key* parent, cm::Reply& reply, std::shared_ptr<Key>& key);
NTSTATUS query(const cm::Request& req, const Key& key, cm::Reply& reply);
}  // namespace nt::roots
