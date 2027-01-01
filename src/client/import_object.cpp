#include "kernel_client.hpp"

#include "image.hpp"
#include "ntsync.hpp"
#include "object.hpp"

namespace nt {

// Inheritance and remote duplication already hold a reference in the target.
// Only reconstruct the client proxy here; never reopen a path or acquire again.
std::shared_ptr<Object> import_object(const InheritedHandle& info) {
    auto di = client().describe_object(info.objid);
    if (!ok(di.status)) return {};
    std::shared_ptr<Object> obj;
    switch (static_cast<ObjType>(di.type)) {
        case ObjType::Token: {
            LogonToken data;
            DefaultDacl dacl;
            if (!ok(client().read_logon(info.objid, data, dacl))) return {};
            auto token = make_logon_token(data, data.session);
            token->state.default_dacl = std::move(dacl);
            obj = std::move(token);
            break;
        }
        case ObjType::File: {
            auto f = std::make_shared<File>();
            if (di.fd < 0) return {};
            f->fd = di.fd;
            di.fd = -1;
            f->owns_fd = f->fd >= 0;
            f->directory = (di.aux & 1) != 0;
            f->delete_on_close = (di.aux & 2) != 0;
            f->dev = File::Dev::Disk;
            f->host_path = di.s1;
            f->nt_path = di.u1;
            f->access = info.access;
            f->options = static_cast<u32>(di.v[1]);
            obj = f;
            break;
        }
        case ObjType::PipeDirectory: {
            auto f = std::make_shared<File>();
            f->directory = true;
            f->dev = File::Dev::Pipe;
            f->access = info.access;
            f->nt_path = std::move(di.u1);
            obj = f;
            break;
        }
        case ObjType::Pipe: {
            auto f = std::make_shared<File>();
            if (di.fd < 0) return {};
            f->fd = di.fd;
            di.fd = -1;
            f->owns_fd = f->fd >= 0;
            f->dev = File::Dev::Pipe;
            f->access = info.access;
            f->pipe_name = di.u1;
            f->pipe_server_end = di.v[0] == 0;
            f->pipe_message = di.v[3];
            f->pipe_read_message = di.v[4];
            f->options = static_cast<u32>(di.v[2]);
            f->nt_path = di.u1;
            obj = f;
            break;
        }
        case ObjType::Section: {
            auto sec = std::make_shared<SectionImage>();
            sec->image = di.v[0] != 0;
            sec->attrs = static_cast<u32>(di.v[1]);
            sec->prot = static_cast<u32>(di.v[2]);
            sec->size = di.v[3];
            sec->nt_path = di.u1;
            sec->host_path = narrow(di.u2);
            if (di.fd < 0) return {};
            sec->fd = di.fd;
            di.fd = -1;
            sec->owns_fd = sec->fd >= 0;
            if (sec->image && !ok(read_image_info(sec->fd, sec->img))) return {};
            obj = sec;
            break;
        }
        case ObjType::Event:
            obj = std::make_shared<Event>();
            break;
        case ObjType::Mutant:
            obj = std::make_shared<Mutant>();
            break;
        case ObjType::Semaphore:
            obj = std::make_shared<Semaphore>();
            break;
        case ObjType::Process: {
            auto p = std::make_shared<Process>();
            p->pid = di.v[0];
            p->session_id = di.v[4];
            p->parent_pid = di.v[1];
            p->create_time = di.v[2];
            p->host_pid = di.v[3];
            p->image_path = di.u1;
            obj = p;
            break;
        }
        case ObjType::Thread: {
            auto t = std::make_shared<Thread>();
            t->pid = di.v[0];
            t->tid = di.v[1];
            t->teb = di.v[2];
            t->start = di.v[3];
            t->param = di.v[4];
            t->create_time = di.v[5];
            t->suspended.store((di.aux & 1) != 0);
            obj = t;
            break;
        }
        case ObjType::Key:
            obj = std::make_shared<Key>();
            break;
        case ObjType::Directory:
            obj = std::make_shared<Object>(ObjType::Directory);
            break;
        case ObjType::SymbolicLink:
            obj = std::make_shared<SymbolicLink>(di.u1);
            break;
        case ObjType::Port: {
            auto p = std::make_shared<Port>();
            p->csr = (di.aux & 1) != 0;
            obj = p;
            break;
        }
        default:
            obj = std::make_shared<Object>(static_cast<ObjType>(di.type));
            break;
    }
    obj->name = std::move(di.canonical);

    if (obj->type == ObjType::File && !(static_cast<File&>(*obj).options & 0x30)) {
        obj->sync_fd = ntsync::create_event(ntsync_device_fd(), true, true);
        if (obj->sync_fd < 0) return {};
    }
    if (is_waitable_type(obj->type) || obj->type == ObjType::IoCompletion) {
        if (!ok(client().get_sync_fd(info.objid, obj->sync_fd)) || obj->sync_fd < 0) return {};
    }
    obj->server_obj = info.objid;
    return obj;
}

}  // namespace nt
