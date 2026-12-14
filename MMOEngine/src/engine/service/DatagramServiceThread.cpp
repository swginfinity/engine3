/*
** Copyright (C) 2007-2019 SWGEmu
** See file COPYING for copying conditions.
*/

#include "system/io/IOProcessor.h"
#include "system/io/IOHandler.h"

#include "engine/core/Core.h"
#include "engine/core/Task.h"

#include "DatagramServiceThread.h"

DatagramServiceThread::DatagramServiceThread() : ServiceMessageHandlerThread("") {
	setInfoLogLevel();
}

DatagramServiceThread::DatagramServiceThread(const String& s) : ServiceMessageHandlerThread(s) {
	setInfoLogLevel();
}

DatagramServiceThread::~DatagramServiceThread() {
}

void DatagramServiceThread::start(int p, int mconn) {
	port = p;

	const static int vars = Core::initializeProperties("DatagramService");

	// New connections from one source IP, per service (0 = unlimited). Existing connections are never affected.
	int maxPerIP = Core::getIntProperty("DatagramService.maxConnectionsPerIP", 64);

	// The global mconn cap is NOT enforced: a spoofed flood could fill it and lock out every new login. This only
	// turns on count-only logging of the connection count against it.
	logConnectionCount = Core::getIntProperty("DatagramService.logConnectionCount", 0) != 0;

	clients = new ServiceClientMap(mconn, maxPerIP);

	if (serviceHandler == nullptr)
		throw ServiceException("no service handler assigned");

	try {
		SocketAddress addr(port);
		socket = new UDPServerSocket(&addr);

		socket->setBlocking(false);
	} catch (const SocketException& e) {
		socket = nullptr;

		error() << "unable to connect to socket on port " << port;

		throw ServiceException(e.getMessage());
	}

	serviceHandler->initialize();

	ServiceThread::start();

	info() << "started on port " << port;
}

void DatagramServiceThread::stop() {
	if (socket != nullptr) {
		ServiceThread::stop();

		socket->close();

		removeConnections();

		info("stopped");
	}
}

void DatagramServiceThread::run() {
	receiveMessages();
}

class MessageReceiverTask : public Task {
	DatagramServiceThread* service;

	Packet* message;
	SocketAddress address;

public:
	MessageReceiverTask(DatagramServiceThread* serv, Packet* packet, const SocketAddress& addr) {
		service = serv;

		message = packet->clone();
		address = addr;
	}

	~MessageReceiverTask() {
		delete message;
	}

	void run() {
		message->reset();

		service->receiveMessage(message, address);
	}
};

class DatagramMessageHandler : public IOHandler {
	DatagramServiceThread* service;

public:
	DatagramMessageHandler(DatagramServiceThread* service) : service(service) {
	}

	void handleInput(FileDescriptor* descriptor) {
		Socket* socket = (Socket*) descriptor;

		SocketAddress addr;
		Packet packet;

		if (socket->readFrom(&packet, &addr) != 0) {
			service->processMessage(&packet, addr);
		}
	}

	void handleOutput(FileDescriptor* descriptor) {
	}

	void handleHangup(FileDescriptor* descriptor) {
	}

	void handleError(FileDescriptor* descriptor) {
	}

};

void DatagramServiceThread::receiveMessages() {
	IOProcessor processor;
	DatagramMessageHandler handler(this);

	socket->setHandler(&handler);

	try {
		processor.initialize(1);
		processor.addFileDescriptor(socket/*, true*/);
	} catch (const IOException& e) {
		e.printStackTrace();
		throw ServiceException(e.getMessage());
	}

	while (doRun) {
		try	{
			processor.pollEvents(1000);
		} catch (SocketException& e) {
			debug(e.getMessage());
		} catch (Exception& e) {
			error(e.getMessage());
			e.printStackTrace();
		} catch (...) {
			fatal("unreported Exception caught");
		}
	}
}

void DatagramServiceThread::processMessage(Packet* packet, const SocketAddress& addr) {
	Reference<MessageReceiverTask*> receiverTask = new MessageReceiverTask(this, packet, addr);

	receiverTask->executeInThread();
}

void DatagramServiceThread::receiveMessage(Packet* packet, SocketAddress& addr) {
	Reference<ServiceClient*> client;

	try {
		uint64 netid = addr.getNetworkID();

		Locker locker(this);

		client = clients->get(netid);

		if (client == nullptr)	{
			// Only a real first packet (a session request) may build a connection object. Anything else from an
			// unknown address is dropped silently, and nothing is sent back.
			if (!serviceHandler->isConnectionRequest(packet))
				return;

			if (logConnectionCount && lastConnectionCountLog.miliDifference(Time::MONOTONIC_TIME) >= 10000) {
				lastConnectionCountLog.updateToCurrentTime(Time::MONOTONIC_TIME);

				info(true) << "connections: " << clients->size() << " of " << clients->getMaxConnections()
					<< " (global cap not enforced, count only)";
			}

			// Checked before createConnection: the handlers register the new client in their own lists there.
			if (!clients->hasCapacityFor(addr.getIPID())) {
				++refusedConnections;

				if (lastRefusalWarning.miliDifference(Time::MONOTONIC_TIME) >= 10000) {
					lastRefusalWarning.updateToCurrentTime(Time::MONOTONIC_TIME);

					warning() << "refused new connection from " << addr.getIPAddress()
						<< ": per-IP connection limit reached (" << refusedConnections << " refused so far)";
				}

				return;
			}

			if ((client = serviceHandler->createConnection(socket, addr)) == nullptr)
				return;

			clients->add(client);
		}

		locker.release();

		if (client->isAvailable()) {
			//serviceFilter->messageReceived(client, &packet);

			serviceHandler->handleMessage(client, packet);
		}
	} catch (SocketException& e) {
		if (!serviceHandler->handleError(client, e))
			setRunning(false);
	}
}
