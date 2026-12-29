use super::*;

impl CatalogClient {
    pub(super) async fn catalog_read(
        &self,
        module_id: Option<&str>,
        control_timeout: Duration,
    ) -> Result<(u64, Vec<CatalogEntry>, bool), CatalogClientError> {
        let recovery = match &self.recovery_guards {
            Some(catalog) => Some((catalog, catalog.lock().await)),
            None => None,
        };
        let mut stream = self.stream.lock().await;
        let reconnected = stream.is_none();
        let mut unfinished = recovery_guards::UnfinishedRead(Some(|| {
            if module_id.is_none() {
                self.publish_fleet_guards(Default::default());
            }
            if let Some(catalog) = &self.recovery_guards {
                catalog.unavailable();
            }
        }));
        let reply = self
            .catalog_entries(module_id, control_timeout, &mut stream)
            .await;
        if let Ok((_, entries)) = &reply {
            // Both the ordinary catalog refresh and recovery's own full read
            // can observe a lost registration. Publish in socket order, before
            // a newer reply can hide that loss from the key-book carrier.
            if module_id.is_none() {
                self.publish_fleet_guards(crate::fleet_carrier::guard_registry(entries));
            }
            unfinished.0 = None;
        }
        drop(unfinished);
        if let (Some((catalog, serial)), Ok((generation, entries)), None) =
            (recovery, &reply, module_id)
        {
            catalog
                .observe(serial, *generation, entries, reconnected)
                .await;
        }
        let (generation, mut modules) = reply?;
        // Keep offers and sharing settings through startup and restart. Older
        // daemons omit state and only list connected modules.
        modules.retain(|entry| {
            matches!(
                entry.state,
                None | Some(
                    CatalogState::Running | CatalogState::Starting | CatalogState::Restarting
                )
            )
        });
        Ok((generation, modules, reconnected))
    }

    async fn catalog_entries(
        &self,
        module_id: Option<&str>,
        control_timeout: Duration,
        stream: &mut Option<TcpStream>,
    ) -> Result<(u64, Vec<CatalogEntry>), CatalogClientError> {
        // A filtered read belongs to the full snapshot's connection. If that
        // connection ended, the next full read must establish the new baseline.
        if stream.is_none() && module_id.is_some() {
            return Err(CatalogClientError::ConnectionClosed);
        }
        let body = serde_json::to_vec(&ClientControlRequest::CatalogList {
            module_id: module_id.map(str::to_owned),
        })
        .expect("catalog.list serialization cannot fail");
        let response = self.control_request(stream, body, control_timeout).await?;
        let response = decode_catalog_response(&response).map_err(|e| {
            CatalogClientError::Rejected(format!("undecodable catalog.list response: {e}"))
        })?;
        let ClientControlResponse::CatalogList {
            generation,
            modules,
            ..
        } = response
        else {
            return Err(CatalogClientError::Rejected(
                "catalog.list answered with a different op".to_string(),
            ));
        };
        Ok((generation, modules))
    }

    pub(super) async fn control_request(
        &self,
        stream: &mut Option<TcpStream>,
        body: Vec<u8>,
        control_timeout: Duration,
    ) -> Result<Vec<u8>, CatalogClientError> {
        let corr = next_nonzero_corr(&self.next_corr);
        // Channel 0 is the control channel; its reserved epoch is 0.
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            corr,
            body,
        )
        .expect("control frame build cannot fail");

        // Own the stream during the request. A cancelled call must not leave
        // a partly written request or partly read reply in the cached stream.
        let result = timeout(control_timeout, async {
            let mut socket = match stream.take() {
                Some(socket) => socket,
                None => self.connect_catalog().await?,
            };
            write_frame(&mut socket, &frame).await.map_err(io_err)?;
            loop {
                let frame = read_frame(&mut socket)
                    .await
                    .map_err(io_err)?
                    .ok_or(CatalogClientError::ConnectionClosed)?;
                if frame.header.channel == 0
                    && frame.header.corr == corr
                    && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
                {
                    *stream = Some(socket);
                    return Ok(frame);
                }
            }
        })
        .await;

        let frame = result.map_err(|_| CatalogClientError::Timeout)??;
        if frame.header.ty == FrameType::Error {
            return Err(CatalogClientError::Rejected(
                String::from_utf8_lossy(&frame.body).into_owned(),
            ));
        }
        Ok(frame.body.to_vec())
    }
}
