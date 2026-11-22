# 001: Offline baseline storage and retrieval

The prototype uses SQLite and deterministic hashing vectors. This avoids requiring a model download, cloud account, or external vector service and makes the local privacy boundary demonstrable. The cost is weak semantic retrieval and no concurrent production scalability. Production deployment should migrate through a vector-store interface to pgvector or Qdrant and a locally served embedding model.
