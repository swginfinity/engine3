/*
** Copyright (C) 2007-2019 SWGEmu
** See file COPYING for copying conditions.
*/

#ifndef SERVICECLIENTMAP_H_
#define SERVICECLIENTMAP_H_

#include "system/lang.h"

#include "ServiceClient.h"

namespace engine {
  namespace service {

	class ServiceClientMap : public HashTable<uint64, ServiceClient*>, 
			public HashTableIterator<uint64, ServiceClient*> {
				
		int maxConnections;

		// Connections per source IP (the high 32 bits of the network id), and the limit on it (0 = unlimited).
		HashTable<uint32, int> perIP;
		int maxPerIP;

	public:
		ServiceClientMap(int maxconn, int maxperip = 0) : HashTable<uint64, ServiceClient*>((int) (maxconn * 1.25f)),
				HashTableIterator<uint64, ServiceClient*>(this) {
			maxConnections = maxconn;
			maxPerIP = maxperip;
	
			setNullValue(nullptr);
			perIP.setNullValue(0);
		}

		// Per-IP limit only; the global maxConnections is not enforced.
		bool hasCapacityFor(uint32 ip) {
			return maxPerIP <= 0 || perIP.get(ip) < maxPerIP;
		}

		bool add(ServiceClient* client) {
			if (HashTable<uint64, ServiceClient*>::put(client->getNetworkID(), client) == nullptr) {
				client->acquire();

				uint32 ip = (uint32) (client->getNetworkID() >> 32);
				perIP.put(ip, perIP.get(ip) + 1);

				return true;
			} else
				return false;
		}

		bool remove(ServiceClient* client) {
			uint32 ip = (uint32) (client->getNetworkID() >> 32);

			if (HashTable<uint64, ServiceClient*>::remove(client->getNetworkID()) != nullptr) {
				client->release();

				int count = perIP.get(ip) - 1;

				if (count > 0)
					perIP.put(ip, count);
				else
					perIP.remove(ip);

				return true;
			} else
				return false;
		}

		void removeAllClients() {
			HashTable<uint64, ServiceClient*>::removeAll();
			perIP.removeAll();
		}

		inline int getMaxConnections() const {
			return maxConnections;
		}
		
	};

  } // namespace service
} // namespace engine

using namespace engine::service;

#endif /*SERVICECLIENTMAP_H_*/
